#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
TCP tests of isa-dnsproxy (length-prefixed messages, RFC 1035 §4.2.2 and RFC 7766)
against the local test DoH upstream from test_forwarding.py.

Run: python3 tests/test_tcp.py (from the repository root, after `make`).
The idle-timeout test waits about 10 s.
"""

import os
import resource
import signal
import socket
import struct
import sys
import time
import unittest

from test_forwarding import PROXY, Proxy, TestUpstream, build_answer, build_big_answer, build_query, rcode_of

MAX_TCP_CONNECTIONS = 512


def frame(message):
    return struct.pack("!H", len(message)) + message


def receive_exactly(sock, length):
    data = b""
    while len(data) < length:
        piece = sock.recv(length - len(data))
        if not piece:
            return None  # connection closed
        data += piece
    return data


def receive_message(sock):
    prefix = receive_exactly(sock, 2)
    if prefix is None:
        return None
    return receive_exactly(sock, struct.unpack("!H", prefix)[0])


def is_closed(sock, timeout):
    """True if the proxy closes the connection within timeout (EOF or reset)."""
    sock.settimeout(timeout)
    try:
        return sock.recv(1) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


class TcpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = TestUpstream()

    @classmethod
    def tearDownClass(cls):
        cls.upstream.close()

    def setUp(self):
        self.proxies = []
        self.sockets = []

    def tearDown(self):
        for sock in self.sockets:
            sock.close()
        for proxy in self.proxies:
            proxy.stop()

    def start_proxy(self, path="/dns-query", **kwargs):
        proxy = Proxy(self.upstream.url(path), **kwargs)
        self.proxies.append(proxy)
        return proxy

    def connect(self, proxy, timeout=5.0):
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # every send() is its own segment
        self.sockets.append(sock)
        return sock

    # --- framing

    def test_query_answered_over_tcp(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        query = build_query(0x8100, "tcp.example")
        sock.sendall(frame(query))
        self.assertEqual(receive_message(sock), build_answer(query))

    def test_several_consecutive_queries_on_one_connection(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        for index in range(5):
            query = build_query(0x8200 + index, "q%d.example" % index)
            sock.sendall(frame(query))
            self.assertEqual(receive_message(sock), build_answer(query))

    def test_message_split_across_segments(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        query = build_query(0x8300, "split.example")
        data = frame(query)
        for position in range(len(data)):  # one byte per segment, the prefix split as well
            sock.send(data[position:position + 1])
            time.sleep(0.01)
        self.assertEqual(receive_message(sock), build_answer(query))

    def test_two_messages_in_one_segment(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        first = build_query(0x8400, "first.example")
        second = build_query(0x8401, "second.example")
        sock.sendall(frame(first) + frame(second))
        answers = {receive_message(sock), receive_message(sock)}
        self.assertEqual(answers, {build_answer(first), build_answer(second)})

    def test_pipelined_queries_answered_in_any_order(self):
        proxy = self.start_proxy("/by-name")
        sock = self.connect(proxy)
        slow = build_query(0x8500, "sleep1.example")
        fast = build_query(0x8501, "fast.example")
        sock.sendall(frame(slow) + frame(fast))
        start = time.monotonic()
        self.assertEqual(receive_message(sock), build_answer(fast), "the fast answer must not wait")
        self.assertLess(time.monotonic() - start, 0.8)
        self.assertEqual(receive_message(sock), build_answer(slow))

    def test_large_response_not_truncated(self):
        proxy = self.start_proxy("/big")
        sock = self.connect(proxy)
        query = build_query(0x8600, "big.example")
        sock.sendall(frame(query))
        response = receive_message(sock)
        self.assertGreater(len(response), 512)
        self.assertEqual(response, build_big_answer(query))
        self.assertFalse(response[2] & 0x02, "TC must not be set over TCP")

    def test_upstream_failure_gives_servfail_over_tcp(self):
        proxy = self.start_proxy("/status-500")
        sock = self.connect(proxy)
        query = build_query(0x8700, "fail.example")
        sock.sendall(frame(query))
        response = receive_message(sock)
        self.assertEqual(response[:2], query[:2])
        self.assertEqual(rcode_of(response), 2)

    # --- dropped messages close the connection

    def test_response_message_closes_connection(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        message = bytearray(build_query(0x8800, "qr1.example"))
        message[2] |= 0x80
        sock.sendall(frame(bytes(message)))
        self.assertTrue(is_closed(sock, 2))
        forwarded = [r for r in self.upstream.requests() if r["body"][12:] == bytes(message[12:])]
        self.assertEqual(forwarded, [], "a dropped message must not reach the upstream")

    def test_short_and_empty_messages_close_connection(self):
        proxy = self.start_proxy()
        for data in (frame(b"\x12\x34\x01"), frame(b"")):
            sock = self.connect(proxy)
            sock.sendall(data)
            self.assertTrue(is_closed(sock, 2), "message %r" % data)

    # --- connection lifetime

    def test_idle_connection_closed_after_10_seconds(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        query = build_query(0x8900, "idle.example")
        sock.sendall(frame(query))
        self.assertEqual(receive_message(sock), build_answer(query))
        start = time.monotonic()
        self.assertTrue(is_closed(sock, 16), "connection not closed")
        elapsed = time.monotonic() - start
        self.assertGreaterEqual(elapsed, 9.5)
        self.assertLessEqual(elapsed, 15.0)

    def test_idle_connection_does_not_stall_udp(self):
        proxy = self.start_proxy()
        idle = self.connect(proxy)
        idle.sendall(b"\x00\x40\x12")  # half of a message, the rest never comes
        query = build_query(0x8a00, "udp.example")
        start = time.monotonic()
        self.assertEqual(proxy.query(query, timeout=2), build_answer(query))
        self.assertLess(time.monotonic() - start, 0.5)
        other = self.connect(proxy)
        other.sendall(frame(query))
        self.assertEqual(receive_message(other), build_answer(query))

    def test_client_closing_mid_message(self):
        proxy = self.start_proxy()
        sock = self.connect(proxy)
        sock.sendall(b"\x00\x40" + b"\x12" * 10)
        sock.close()
        self.sockets.remove(sock)
        time.sleep(0.2)
        self.assertIsNone(proxy.process.poll(), "proxy must survive")
        query = build_query(0x8b00, "after.example")
        self.assertEqual(proxy.query(query), build_answer(query))

    def test_client_closing_with_query_in_flight(self):
        proxy = self.start_proxy("/delay-0.5")
        sock = self.connect(proxy)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with RST
        sock.sendall(frame(build_query(0x8c00, "gone.example")))
        time.sleep(0.1)
        sock.close()
        self.sockets.remove(sock)
        time.sleep(0.8)  # the upstream answer arrives for a closed connection
        self.assertIsNone(proxy.process.poll(), "proxy must survive")
        query = build_query(0x8c01, "next.example")
        other = self.connect(proxy)
        other.sendall(frame(query))
        self.assertEqual(receive_message(other), build_answer(query))

    def test_half_closed_client_still_gets_answer(self):
        proxy = self.start_proxy("/delay-0.3")
        sock = self.connect(proxy)
        query = build_query(0x8d00, "half.example")
        sock.sendall(frame(query))
        sock.shutdown(socket.SHUT_WR)
        self.assertEqual(receive_message(sock), build_answer(query))
        self.assertTrue(is_closed(sock, 2), "closed after the answer")

    def test_sigterm_answers_inflight_tcp_query_servfail(self):
        proxy = self.start_proxy("/delay-5", timeout=10)
        sock = self.connect(proxy)
        query = build_query(0x8e00, "inflight.example")
        sock.sendall(frame(query))
        time.sleep(0.5)
        start = time.monotonic()
        proxy.process.send_signal(signal.SIGTERM)
        response = receive_message(sock)
        self.assertIsNotNone(response)
        self.assertEqual(response[:2], query[:2])
        self.assertEqual(rcode_of(response), 2)
        self.assertEqual(proxy.process.wait(2), 0)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_sigterm_answers_inflight_udp_and_tcp_queries(self):
        proxy = self.start_proxy("/delay-5", timeout=10)
        tcp_queries = [build_query(0x9000 + i, "tcp-inflight%d.example" % i) for i in range(3)]
        udp_query = build_query(0x9100, "udp-inflight.example")
        tcp_socket = self.connect(proxy)
        tcp_socket.sendall(b"".join(frame(query) for query in tcp_queries))
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sockets.append(udp_socket)
        udp_socket.sendto(udp_query, ("127.0.0.1", proxy.port))
        time.sleep(0.5)

        start = time.monotonic()
        proxy.process.send_signal(signal.SIGTERM)
        tcp_answers = {}
        for _ in tcp_queries:
            response = receive_message(tcp_socket)
            self.assertIsNotNone(response, "every in-flight TCP query is answered")
            tcp_answers[response[:2]] = response
        udp_socket.settimeout(2)
        udp_answer, _ = udp_socket.recvfrom(65535)

        for query in tcp_queries:
            self.assertEqual(rcode_of(tcp_answers[query[:2]]), 2)
        self.assertEqual(udp_answer[:2], udp_query[:2])
        self.assertEqual(rcode_of(udp_answer), 2)
        self.assertTrue(is_closed(tcp_socket, 2), "connection closed at shutdown")
        self.assertEqual(proxy.process.wait(2), 0)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_sigint_with_open_idle_connections(self):
        proxy = self.start_proxy()
        idle = [self.connect(proxy) for _ in range(5)]
        idle[0].sendall(b"\x00\x40\x12")  # half of a message
        time.sleep(0.2)
        start = time.monotonic()
        proxy.process.send_signal(signal.SIGINT)
        self.assertEqual(proxy.process.wait(2), 0)
        self.assertLess(time.monotonic() - start, 2.0)
        for sock in idle:
            self.assertTrue(is_closed(sock, 1))

    # --- connection limit

    def test_connection_limit(self):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        needed = MAX_TCP_CONNECTIONS + 64
        if soft < needed:
            if hard != resource.RLIM_INFINITY and hard < needed:
                self.skipTest("file descriptor limit too low")
            resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
        proxy = self.start_proxy()
        sockets = [self.connect(proxy) for _ in range(MAX_TCP_CONNECTIONS)]
        time.sleep(0.3)  # let the proxy accept all of them
        extra = self.connect(proxy)
        self.assertTrue(is_closed(extra, 2), "connection over the limit must be closed")

        query = build_query(0x8f00, "limit.example")
        sockets[0].sendall(frame(query))
        self.assertEqual(receive_message(sockets[0]), build_answer(query), "open connections keep working")

        sockets[1].close()
        self.sockets.remove(sockets[1])
        time.sleep(0.3)
        again = self.connect(proxy)
        again.sendall(frame(query))
        self.assertEqual(receive_message(again), build_answer(query), "a freed place can be used again")


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
