#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
Forwarding tests of isa-dnsproxy against a local test DoH upstream.

The upstream is an HTTP/1.1 server (optionally with TLS) running in this process, so the
tests can inspect every request it received. The path of the -u URL selects its behaviour:

  /dns-query    normal answer (A record derived from the name)
  /nxdomain     RCODE NXDOMAIN, no answer
  /with-opt     normal answer plus an OPT record with an option
  /delay-<s>    normal answer after <s> seconds
  /status-500   HTTP 500
  /redirect     HTTP 302 to /dns-query (must not be followed)
  /short        5-byte body
  /qr0          answer with QR = 0
  /wrong-name   answer for a different QNAME
  /upper-name   answer with the QNAME in upper case (must be accepted)
  /by-name      normal answer, delayed by <s> seconds if the first label is "sleep<s>"
  /big          normal answer with 60 A records (over 512 octets)
  /big-<n>      normal answer with <n> A records
  /big-opt      /big plus an OPT record with an option

Run: python3 tests/test_forwarding.py (from the repository root, after `make`).
"""

import hashlib
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROXY = os.path.join(ROOT_DIR, "isa-dnsproxy")

TYPE_A = 1
CLASS_IN = 1


# --------------------------------------------------------------------------- DNS helpers

def encode_name(name):
    wire = b""
    for label in name.rstrip(".").split("."):
        if label:
            wire += bytes([len(label)]) + label.encode()
    return wire + b"\x00"


def build_query(query_id, name, qtype=TYPE_A, rd=True, with_opt=False, cd=False):
    flags = (0x0100 if rd else 0) | (0x0010 if cd else 0)
    arcount = 1 if with_opt else 0
    message = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, arcount)
    message += encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    if with_opt:
        message += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)  # bare OPT, like dig
    return message


def question_end(message):
    position = 12
    while message[position] != 0:
        position += 1 + message[position]
    return position + 1 + 4


UPSTREAM_OPT = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 6) + struct.pack("!HH", 15, 2) + b"\x00\x12"


def build_answer(query, rcode=0, with_opt=False, qr=True, name_override=None, upper=False):
    """Deterministic upstream answer for a query (the ID is copied from the query)."""
    query_id, query_flags = struct.unpack("!HH", query[:4])
    flags = (0x8000 if qr else 0) | (query_flags & 0x7900) | 0x0080 | rcode  # QR, OPCODE, RD, RA
    question = query[12:question_end(query)]
    if name_override is not None:
        question = encode_name(name_override) + question[-4:]
    if upper:
        question = question.upper()  # length octets are < 64, unaffected
    answers = b""
    ancount = 0
    if rcode == 0:
        address = hashlib.sha256(question[:-4].lower()).digest()[:4]
        answers = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, CLASS_IN, 300, 4) + address
        ancount = 1
    additional = b""
    if with_opt:
        additional = UPSTREAM_OPT
    header = struct.pack("!HHHHHH", query_id, flags, 1, ancount, 0, 1 if with_opt else 0)
    return header + question + answers + additional


def build_big_answer(query, count=60, with_opt=False):
    """Answer with many A records, longer than the 512-octet UDP limit."""
    answer = build_answer(query)
    record = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, CLASS_IN, 300, 4)
    extra = b"".join(record + bytes([10, 0, index // 256, index % 256]) for index in range(count - 1))
    message = answer[:6] + struct.pack("!H", count) + answer[8:] + extra
    if with_opt:
        message = message[:10] + struct.pack("!H", 1) + message[12:] + UPSTREAM_OPT
    return message


def first_label(message):
    return message[13:13 + message[12]].decode(errors="replace")


def with_id(message, query_id):
    return struct.pack("!H", query_id) + message[2:]


def rcode_of(message):
    return message[3] & 0x0F


# --------------------------------------------------------------------------- test upstream

class DohHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive, HTTP/1.1 only (no HTTP/2)

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        with self.server.lock:
            self.server.requests.append({
                "method": "POST",
                "path": self.path,
                "content_type": self.headers.get("Content-Type"),
                "accept": self.headers.get("Accept"),
                "body": body,
            })
        path = self.path
        if path.startswith("/delay-"):
            time.sleep(float(path[len("/delay-"):]))
            path = "/dns-query"
        if path == "/by-name":
            label = first_label(body)
            if label.startswith("sleep"):
                time.sleep(float(label[len("sleep"):]))
            path = "/dns-query"
        if path == "/status-500":
            self.reply(500, b"error", "text/plain")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/dns-query")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/short":
            self.reply(200, b"\x00\x00\x81\x80\x00")
        elif path == "/qr0":
            self.reply(200, build_answer(body, qr=False))
        elif path == "/wrong-name":
            self.reply(200, build_answer(body, name_override="wrong.example."))
        elif path == "/upper-name":
            self.reply(200, build_answer(body, upper=True))
        elif path == "/nxdomain":
            self.reply(200, build_answer(body, rcode=3))
        elif path == "/big":
            self.reply(200, build_big_answer(body))
        elif path == "/big-opt":
            self.reply(200, build_big_answer(body, with_opt=True))
        elif path.startswith("/big-"):
            self.reply(200, build_big_answer(body, count=int(path[len("/big-"):])))
        elif path == "/with-opt":
            self.reply(200, build_answer(body, with_opt=True))
        else:
            self.reply(200, build_answer(body))

    def reply(self, status, body, content_type="application/dns-message"):
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass  # the proxy gave up (timeout, shutdown)


class QuietHTTPServer(ThreadingHTTPServer):
    # The default listen backlog is 5: with more parallel connections from the proxy macOS
    # resets the extra ones ("Failure when receiving data from the peer")
    request_queue_size = 128

    def handle_error(self, request, client_address):
        # The proxy closes connections on purpose (rejected certificate, timeout, shutdown);
        # the default handler would print a traceback for every such case
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


class TestUpstream:
    def __init__(self, tls_context=None):
        self.server = QuietHTTPServer(("127.0.0.1", 0), DohHandler)
        self.server.daemon_threads = True
        self.server.requests = []
        self.server.lock = threading.Lock()
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.scheme = "https" if tls_context is not None else "http"
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path="/dns-query"):
        return "%s://127.0.0.1:%d%s" % (self.scheme, self.port, path)

    def requests(self):
        with self.server.lock:
            return list(self.server.requests)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# --------------------------------------------------------------------------- proxy process

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
         socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
        try:
            tcp.bind(("127.0.0.1", port))
        except OSError:
            return free_port()
        return port


class Proxy:
    def __init__(self, url, timeout=3, extra_args=(), env=None, address="127.0.0.1"):
        self.address = address
        self.family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.port = free_port()
        args = [PROXY, "-u", url, "-p", str(self.port), "-a", address, "-w", str(timeout)]
        args += list(extra_args)
        self.process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.stderr_lines = []
        self.stdout_lines = []  # query log; read all the time, a full pipe would block the proxy
        self.listening = threading.Event()
        self.reader = threading.Thread(target=self._read_stderr, daemon=True)
        self.reader.start()
        self.log_reader = threading.Thread(target=self._read_stdout, daemon=True)
        self.log_reader.start()
        if not self.listening.wait(5):
            self.stop()
            raise RuntimeError("proxy did not start: %r" % self.stderr_lines)

    def _read_stderr(self):
        count = 0
        for line in self.process.stderr:
            text = line.decode(errors="replace").rstrip("\n")
            self.stderr_lines.append(text)
            if text.startswith("listening on "):
                count += 1
                if count == 2:  # -a 127.0.0.1: UDP and TCP
                    self.listening.set()

    def _read_stdout(self):
        for line in self.process.stdout:
            self.stdout_lines.append(line.decode(errors="replace").rstrip("\n"))

    def query(self, message, timeout=5.0, sock=None):
        own_socket = sock is None
        if own_socket:
            sock = socket.socket(self.family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(message, (self.address, self.port))
            data, sender = sock.recvfrom(65535)
            assert sender[1] == self.port, "response must leave from the listening socket"
            return data
        except socket.timeout:
            return None
        finally:
            if own_socket:
                sock.close()

    def stop(self, sig=signal.SIGTERM, wait=3.0):
        if self.process.poll() is None:
            self.process.send_signal(sig)
        try:
            return self.process.wait(wait)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            return None
        finally:
            self.reader.join(1)
            self.log_reader.join(1)
            self.process.stdout.close()
            self.process.stderr.close()


# --------------------------------------------------------------------------- tests

class ForwardingTest(unittest.TestCase):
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

    def requests_for(self, path):
        return [r for r in self.upstream.requests() if r["path"] == path]

    def assert_servfail(self, query, response):
        self.assertIsNotNone(response, "no response")
        self.assertEqual(response[:2], query[:2], "client ID")
        self.assertEqual(rcode_of(response), 2, "RCODE SERVFAIL")
        self.assertTrue(response[2] & 0x80, "QR = 1")
        self.assertEqual(response[2] & 0x78, query[2] & 0x78, "OPCODE copied")
        self.assertEqual(response[2] & 0x01, query[2] & 0x01, "RD copied")
        self.assertFalse(response[2] & 0x04, "AA = 0")
        self.assertTrue(response[3] & 0x80, "RA = 1")
        self.assertEqual(response[3] & 0x10, query[3] & 0x10, "CD copied")
        self.assertFalse(response[3] & 0x60, "Z = AD = 0")

    # --- relaying

    def test_answer_relayed_unchanged_except_id(self):
        proxy = self.start_proxy("/dns-query")
        query = build_query(0xBEEF, "www.example.com", with_opt=True)
        response = proxy.query(query)
        self.assertEqual(response, build_answer(query))

    def test_request_is_rfc8484_post_with_id_zero(self):
        proxy = self.start_proxy("/dns-query")
        query = build_query(0x1234, "rfc8484.example")
        proxy.query(query)
        request = [r for r in self.requests_for("/dns-query") if b"rfc8484" in r["body"]][-1]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["content_type"], "application/dns-message")
        self.assertEqual(request["accept"], "application/dns-message")
        self.assertEqual(request["body"], with_id(query, 0), "query unchanged except ID 0")

    def test_one_upstream_request_per_query(self):
        proxy = self.start_proxy("/dns-query")
        names = ["count%d.example" % i for i in range(5)]
        for i, name in enumerate(names):
            self.assertIsNotNone(proxy.query(build_query(100 + i, name)))
        for name in names:
            matching = [r for r in self.upstream.requests() if encode_name(name) in r["body"]]
            self.assertEqual(len(matching), 1, name)

    def test_non_noerror_rcode_relayed(self):
        proxy = self.start_proxy("/nxdomain")
        query = build_query(0x0303, "missing.example")
        self.assertEqual(proxy.query(query), build_answer(query, rcode=3))

    def test_upstream_opt_relayed_unchanged(self):
        proxy = self.start_proxy("/with-opt")
        query = build_query(0x4141, "opt.example", with_opt=True)
        self.assertEqual(proxy.query(query), build_answer(query, with_opt=True))

    def test_qname_case_difference_accepted(self):
        proxy = self.start_proxy("/upper-name")
        query = build_query(0x5151, "case.example")
        self.assertEqual(proxy.query(query), build_answer(query, upper=True))

    def test_same_id_from_two_clients(self):
        proxy = self.start_proxy("/delay-0.5")
        queries = [build_query(0x4242, "first.example"), build_query(0x4242, "second.example")]
        results = [None, None]

        def ask(index):
            results[index] = proxy.query(queries[index])

        threads = [threading.Thread(target=ask, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        for index in range(2):
            self.assertEqual(results[index], build_answer(queries[index]))

    def test_parallel_requests_over_http11(self):
        # 10 queries to an upstream delayed by 2 s: answered in parallel, not one after another
        proxy = self.start_proxy("/delay-2", timeout=5)
        queries = [build_query(0x1000 + i, "parallel%d.example" % i) for i in range(10)]
        results = [None] * len(queries)

        def ask(index):
            results[index] = proxy.query(queries[index], timeout=8)

        start = time.monotonic()
        threads = [threading.Thread(target=ask, args=(i,)) for i in range(len(queries))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = time.monotonic() - start
        for index, query in enumerate(queries):
            self.assertEqual(results[index], build_answer(query))
        self.assertLess(elapsed, 4.0, "requests were not processed in parallel")

    def test_queries_above_cap_answered_servfail_at_once(self):
        # 300 queries to an upstream delayed by 2 s: the first 256 wait for it, the rest is
        # above the cap and must be answered SERVFAIL immediately; every query gets one answer
        cap = 256
        count = 300
        proxy = self.start_proxy("/delay-2", timeout=5)
        cap_lines = [line for line in proxy.stderr_lines if line.startswith("max outstanding upstream requests:")]
        self.assertEqual(cap_lines, ["max outstanding upstream requests: %d" % cap])

        queries = {0x2000 + i: build_query(0x2000 + i, "cap%d.example" % i) for i in range(count)}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        try:
            start = time.monotonic()
            # Sent in short bursts: 300 datagrams at once can overflow the proxy's kernel receive
            # buffer (each small datagram is accounted at about 1 KiB) and UDP drops the rest
            # silently. The whole batch still takes far less than the upstream delay
            for index, query in enumerate(queries.values()):
                sock.sendto(query, ("127.0.0.1", proxy.port))
                if index % 25 == 24:
                    time.sleep(0.01)
            answers = {}
            servfail_times = []
            sock.settimeout(6)
            while len(answers) < count:
                response, _ = sock.recvfrom(65535)
                query_id = struct.unpack("!H", response[:2])[0]
                self.assertNotIn(query_id, answers, "exactly one answer per query")
                answers[query_id] = response
                if rcode_of(response) == 2:
                    servfail_times.append(time.monotonic() - start)
        finally:
            sock.close()

        self.assertGreaterEqual(len(servfail_times), count - cap, "queries above the cap get SERVFAIL")
        immediate = [t for t in servfail_times if t < 1.0]
        self.assertGreaterEqual(len(immediate), count - cap, "SERVFAIL above the cap must not wait for the upstream")
        for query_id, response in answers.items():
            if rcode_of(response) == 2:
                self.assert_servfail(queries[query_id], response)

        # The cap is released after the answers: a new query is forwarded again
        query = build_query(0x2fff, "after-cap.example")
        self.assertEqual(proxy.query(query, timeout=4), build_answer(query))

        # Every query is logged "forwarded", those above the cap with SERVFAIL
        proxy.stop()
        forwarded = [line for line in proxy.stdout_lines if line.split(" ")[4] == "forwarded"]
        self.assertEqual(len(forwarded), count + 1)
        self.assertGreaterEqual(len([line for line in forwarded if line.endswith(" SERVFAIL")]), count - cap)

    # --- dropped messages (steps 1 and 2)

    def test_short_and_response_messages_dropped(self):
        proxy = self.start_proxy("/dns-query")
        before = len(self.upstream.requests())
        self.assertIsNone(proxy.query(b"", timeout=0.5))
        self.assertIsNone(proxy.query(b"\x12\x34\x01\x00\x00", timeout=0.5))
        response_message = bytearray(build_query(0x7777, "qr.example"))
        response_message[2] |= 0x80
        self.assertIsNone(proxy.query(bytes(response_message), timeout=0.5))
        self.assertEqual(len(self.upstream.requests()), before, "dropped messages must not be forwarded")

    # --- SERVFAIL cases

    def test_http_error_gives_servfail(self):
        proxy = self.start_proxy("/status-500")
        query = build_query(0x5000, "error.example", cd=True)
        self.assert_servfail(query, proxy.query(query))

    def test_redirect_not_followed(self):
        proxy = self.start_proxy("/redirect")
        before = len(self.requests_for("/dns-query"))
        query = build_query(0x3020, "redirect.example")
        self.assert_servfail(query, proxy.query(query))
        self.assertEqual(len(self.requests_for("/dns-query")), before, "redirect was followed")

    def test_invalid_bodies_give_servfail(self):
        for path in ("/short", "/qr0", "/wrong-name"):
            with self.subTest(path=path):
                proxy = self.start_proxy(path)
                query = build_query(0x6000, "invalid.example")
                self.assert_servfail(query, proxy.query(query))

    def test_timeout_gives_servfail(self):
        proxy = self.start_proxy("/delay-4", timeout=1)
        query = build_query(0x7100, "slow.example")
        start = time.monotonic()
        response = proxy.query(query, timeout=5)
        elapsed = time.monotonic() - start
        self.assert_servfail(query, response)
        self.assertGreater(elapsed, 0.8, "SERVFAIL before the timeout")
        self.assertLess(elapsed, 2.0, "SERVFAIL later than TIMEOUT + 1 s")

    def test_connection_refused_gives_servfail(self):
        port = free_port()  # nothing listens there
        proxy = Proxy("http://127.0.0.1:%d/dns-query" % port)
        self.proxies.append(proxy)
        query = build_query(0x7200, "refused.example")
        start = time.monotonic()
        self.assert_servfail(query, proxy.query(query))
        self.assertLess(time.monotonic() - start, 1.0, "SERVFAIL as soon as the connection fails")

    def test_unresolvable_host_gives_servfail(self):
        proxy = Proxy("https://upstream.invalid/dns-query", timeout=2)  # .invalid never resolves
        self.proxies.append(proxy)
        query = build_query(0x7300, "unresolvable.example")
        self.assert_servfail(query, proxy.query(query, timeout=4))

    # --- shutdown

    def test_sigterm_answers_inflight_query_servfail(self):
        proxy = self.start_proxy("/delay-5", timeout=10)
        query = build_query(0x7400, "inflight.example")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(query, ("127.0.0.1", proxy.port))
            time.sleep(0.5)
            start = time.monotonic()
            proxy.process.send_signal(signal.SIGTERM)
            sock.settimeout(2)
            response, _ = sock.recvfrom(65535)
            self.assert_servfail(query, response)
            self.assertEqual(proxy.process.wait(2), 0)
            self.assertLess(time.monotonic() - start, 2.0)
        finally:
            sock.close()


@unittest.skipIf(shutil.which("openssl") is None, "openssl not available")
class TlsTest(unittest.TestCase):
    """Certificate verification: untrusted certificate, --insecure, SSL_CERT_FILE."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        cls.cert = os.path.join(cls.directory, "cert.pem")
        key = os.path.join(cls.directory, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-keyout", key, "-out", cls.cert, "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.upstream = TestUpstream(tls_context=context)

    @classmethod
    def tearDownClass(cls):
        cls.upstream.close()
        shutil.rmtree(cls.directory)

    def run_query(self, extra_args=(), env=None):
        proxy = Proxy(self.upstream.url(), extra_args=extra_args, env=env)
        try:
            query = build_query(0x7500, "tls.example")
            return query, proxy.query(query)
        finally:
            proxy.stop()

    def test_untrusted_certificate_gives_servfail(self):
        env = dict(os.environ)
        env.pop("SSL_CERT_FILE", None)
        query, response = self.run_query(env=env)
        self.assertEqual(rcode_of(response), 2)

    def test_insecure_accepts_untrusted_certificate(self):
        query, response = self.run_query(extra_args=["--insecure"])
        self.assertEqual(response, build_answer(query))

    def test_ssl_cert_file_is_used(self):
        env = dict(os.environ)
        env["SSL_CERT_FILE"] = self.cert
        query, response = self.run_query(env=env)
        self.assertEqual(response, build_answer(query))


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
