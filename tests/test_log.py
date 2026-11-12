#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
Query log tests of isa-dnsproxy: one line on stdout per received message in the format
<timestamp> <client> <qname> <qtype> <verdict> <rcode>, validated by the regex from the assignment.

Run: python3 tests/test_log.py (from the repository root, after `make`).
"""

import datetime
import os
import re
import signal
import socket
import struct
import sys
import time
import unittest

from test_forwarding import PROXY, Proxy, TestUpstream, build_query
from test_messages import header, message_with, opt_record, question
from test_tcp import frame, is_closed, receive_message

# The regex from the assignment, unchanged (Python re understands the PCRE syntax used)
LOG_REGEX = re.compile(
    r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2}) ((?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]):\d{1,5} '
    r'(-|\.|(?:(?:[^\sA-Z\\.;()@$"]|\\[0-9]{3}|\\[.;()@$"\\])+\.)+) (-|[A-Z][A-Z0-9-]*|TYPE\d+) '
    r'(local|blocked|forwarded|invalid|dropped) (-|[A-Z]+|RCODE\d+)$')


def raw_name(*labels):
    """Wire-format name from raw label bytes (labels may contain dots, spaces, any octets)."""
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


class LogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = TestUpstream()

    @classmethod
    def tearDownClass(cls):
        cls.upstream.close()

    def setUp(self):
        self.proxies = []

    def tearDown(self):
        for proxy in self.proxies:
            proxy.stop()

    def start_proxy(self, path="/dns-query", **kwargs):
        proxy = Proxy(self.upstream.url(path), **kwargs)
        self.proxies.append(proxy)
        return proxy

    def wait_lines(self, proxy, count, timeout=3.0):
        deadline = time.monotonic() + timeout
        while len(proxy.stdout_lines) < count and time.monotonic() < deadline:
            time.sleep(0.02)
        return list(proxy.stdout_lines)

    def send_udp(self, proxy, message, expect_answer=True):
        """Sends one datagram, returns the client port used (the log must show it)."""
        sock = socket.socket(proxy.family, socket.SOCK_DGRAM)
        try:
            sock.bind((proxy.address, 0))
            sock.settimeout(3)
            sock.sendto(message, (proxy.address, proxy.port))
            if expect_answer:
                sock.recvfrom(65535)
            return sock.getsockname()[1]
        finally:
            sock.close()

    def log_one(self, proxy, message, expect_answer=True):
        """Sends a message and returns the fields of the single new log line."""
        before = len(proxy.stdout_lines)
        port = self.send_udp(proxy, message, expect_answer)
        lines = self.wait_lines(proxy, before + 1)
        time.sleep(0.05)  # no second line may follow
        lines = list(proxy.stdout_lines)
        self.assertEqual(len(lines), before + 1, "exactly one line per message: %r" % lines[before:])
        line = lines[-1]
        self.assertRegex(line, LOG_REGEX)
        fields = line.split(" ")
        address = proxy.address
        if proxy.family == socket.AF_INET6:
            address = "[%s]" % address
        self.assertEqual(fields[1], "%s:%d" % (address, port), "client address and port")
        return fields

    def assert_fields(self, fields, qname, qtype, verdict, rcode):
        self.assertEqual(fields[2:], [qname, qtype, verdict, rcode])

    # --- verdicts and RCODEs

    def test_forwarded_lines(self):
        proxy = self.start_proxy()
        self.assert_fields(self.log_one(proxy, build_query(0x100, "MiXeD.Example.COM")),
                           "mixed.example.com.", "A", "forwarded", "NOERROR")
        nx = self.start_proxy("/nxdomain")
        self.assert_fields(self.log_one(nx, build_query(0x101, "nx.example")), "nx.example.", "A", "forwarded", "NXDOMAIN")
        failing = self.start_proxy("/status-500")
        self.assert_fields(self.log_one(failing, build_query(0x102, "fail.example", qtype=28)),
                           "fail.example.", "AAAA", "forwarded", "SERVFAIL")

    def test_dropped_lines(self):
        proxy = self.start_proxy()
        response = bytearray(build_query(0x200, "qr.example"))
        response[2] |= 0x80
        for message in (b"", b"\x12\x34\x01", bytes(response)):
            self.assert_fields(self.log_one(proxy, message, expect_answer=False), "-", "-", "dropped", "-")

    def test_invalid_lines(self):
        proxy = self.start_proxy()
        cases = [
            (message_with("op.example", flags=0x0100 | (2 << 11)), "-", "-", "NOTIMP"),       # step 3
            (header(qdcount=0), "-", "-", "FORMERR"),                                        # step 4
            (header() + b"\x40" + b"a" * 64 + b"\x00\x00\x01\x00\x01", "-", "-", "FORMERR"),  # step 5
            (header(ancount=1) + question("six.example") + opt_record(), "six.example.", "A", "FORMERR"),
            (message_with("version.bind", qtype=16, qclass=3), "version.bind.", "TXT", "NOTIMP"),
            (message_with("xfr.example", qtype=252), "xfr.example.", "AXFR", "REFUSED"),
            (message_with("ixfr.example", qtype=251), "ixfr.example.", "IXFR", "REFUSED"),
        ]
        for message, qname, qtype, rcode in cases:
            self.assert_fields(self.log_one(proxy, message), qname, qtype, "invalid", rcode)

    # --- QTYPE mnemonics

    def test_type_mnemonics(self):
        proxy = self.start_proxy()
        for qtype, mnemonic in ((65, "HTTPS"), (255, "ANY"), (99, "SPF"), (35, "NAPTR"), (23, "NSAP-PTR"),
                                (257, "CAA"), (64, "SVCB"), (6, "SOA"), (54, "TYPE54"), (65534, "TYPE65534")):
            fields = self.log_one(proxy, message_with("types.example", qtype=qtype))
            self.assert_fields(fields, "types.example.", mnemonic, "forwarded", "NOERROR")

    # --- QNAME presentation form

    def test_root_name(self):
        proxy = self.start_proxy()
        self.assert_fields(self.log_one(proxy, header() + b"\x00" + struct.pack("!HH", 2, 1)),
                           ".", "NS", "forwarded", "NOERROR")

    def test_name_escaping(self):
        proxy = self.start_proxy()
        cases = [
            (raw_name(b"a.b", b"example"), "a\\.b.example."),
            (raw_name(b"a b", b"example"), "a\\032b.example."),
            (raw_name(b";()@$\"\\", b"x"), "\\;\\(\\)\\@\\$\\\"\\\\.x."),
            (raw_name(b"\x00\x7f\xff", b"x"), "\\000\\127\\255.x."),
            (raw_name(b"!~-_*", b"x"), "!~-_*.x."),
            (raw_name(b"UPPER", b"Case"), "upper.case."),
        ]
        for wire_name, expected in cases:
            message = header() + wire_name + struct.pack("!HH", 1, 1)
            fields = self.log_one(proxy, message)
            self.assert_fields(fields, expected, "A", "forwarded", "NOERROR")

    # --- timestamp and client

    def test_timestamp_is_local_time_now(self):
        proxy = self.start_proxy()
        fields = self.log_one(proxy, build_query(0x300, "time.example"))
        logged = datetime.datetime.fromisoformat(fields[0].replace("Z", "+00:00"))
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLess(abs((now - logged).total_seconds()), 5)
        local_offset = datetime.datetime.now().astimezone().utcoffset()
        self.assertEqual(logged.utcoffset(), local_offset, "local time with its offset")

    @unittest.skipIf(not socket.has_ipv6, "no IPv6")
    def test_ipv6_client(self):
        try:
            proxy = self.start_proxy(address="::1")
        except RuntimeError:
            self.skipTest("::1 not available")
        fields = self.log_one(proxy, build_query(0x400, "v6.example"))
        self.assertTrue(fields[1].startswith("[::1]:"), fields[1])

    # --- TCP

    def test_tcp_lines(self):
        proxy = self.start_proxy()
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as sock:
            port = sock.getsockname()[1]
            for index in range(3):
                sock.sendall(frame(build_query(0x500 + index, "tcp%d.example" % index)))
                receive_message(sock)
            sock.sendall(frame(b"\x12\x34"))  # dropped: the connection is closed
            self.assertTrue(is_closed(sock, 2))
        lines = self.wait_lines(proxy, 4)
        self.assertEqual(len(lines), 4)
        for line in lines:
            self.assertRegex(line, LOG_REGEX)
            self.assertEqual(line.split(" ")[1], "127.0.0.1:%d" % port)
        self.assertEqual(sorted(line.split(" ")[2] for line in lines[:3]),
                         ["tcp0.example.", "tcp1.example.", "tcp2.example."])
        self.assertEqual(lines[3].split(" ")[2:], ["-", "-", "dropped", "-"])

    def test_client_closing_mid_message_not_logged(self):
        proxy = self.start_proxy()
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as sock:
            sock.sendall(b"\x00\x40" + b"\x12" * 10)
        time.sleep(0.3)
        self.assertEqual(proxy.stdout_lines, [])

    # --- shutdown

    def test_inflight_queries_logged_at_shutdown(self):
        proxy = self.start_proxy("/delay-5", timeout=10)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.sendto(build_query(0x600, "late-udp.example"), ("127.0.0.1", proxy.port))
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as tcp:
                tcp.sendall(frame(build_query(0x601, "late-tcp.example")))
                time.sleep(0.5)
                proxy.process.send_signal(signal.SIGTERM)
                self.assertEqual(proxy.process.wait(2), 0)
        finally:
            udp.close()
        lines = self.wait_lines(proxy, 2)
        self.assertEqual(sorted(line.split(" ", 2)[2] for line in lines),
                         ["late-tcp.example. A forwarded SERVFAIL", "late-udp.example. A forwarded SERVFAIL"])


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
