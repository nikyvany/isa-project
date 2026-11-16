#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
Blocklist tests of isa-dnsproxy: file format (hosts(5) lines, comments, CRLF, several names
per line, start-up errors), subtree matching on label boundaries, the NXDOMAIN response,
the query log, and that blocked names never reach the upstream.

Run: python3 tests/test_blocklist.py (from the repository root, after `make`).
"""

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from test_forwarding import PROXY, Proxy, TestUpstream, build_answer, build_query, rcode_of
import test_messages  # module import: a class imported by name would be run here a second time
from test_messages import header, message_with
from test_tcp import frame, receive_message

NXDOMAIN = 3

VALID_LIST = (
    "# advertising\r\n"
    "ads.example.com\r\n"
    "0.0.0.0 tracker.example.net telemetry.example.net # trailing comment\r\n"
    ":: ipv6.example.org\r\n"
    "127.0.0.1 localhost\r\n"
    "::1 ip6-localhost ip6-loopback\r\n"
    "255.255.255.255 broadcasthost\r\n"
    "UPPER.Example.COM.\r\n"
    "\tspaced.example \t \r\n"
    "hash.example#not-a-comment-start\r\n"
    "under_score.example -dash.example\r\n"
    "\r\n"
    "   \r\n"
    "# only a comment\r\n"
    "last.example"  # no final newline
)

BLOCKED_NAMES = [
    "ads.example.com", "x.y.ads.example.com", "ADS.Example.Com", "ads.example.com.",
    "tracker.example.net", "telemetry.example.net", "ipv6.example.org", "upper.example.com",
    "spaced.example", "hash.example", "under_score.example", "-dash.example", "last.example",
    "second.example", "deep.second.example",
]

ALLOWED_NAMES = [
    "bads.example.com", "example.com", "com", "localhost", "ip6-localhost", "broadcasthost",
    "trackers.example.net", "example.net", "not-a-comment-start", "ads.example.com.evil",
]


def raw_name(*labels):
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


class BlocklistTest(unittest.TestCase):
    assert_built = test_messages.MessageTest.assert_built

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        cls.upstream = TestUpstream()
        first = cls.write_file("ads.txt", VALID_LIST)
        second = cls.write_file("second.txt", "second.example\n")
        empty = cls.write_file("empty.txt", "")
        cls.proxy = Proxy(cls.upstream.url(), extra_args=["-b", first, "-b", second, "-b", empty])

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.upstream.close()
        shutil.rmtree(cls.directory)

    @classmethod
    def write_file(cls, name, content):
        path = os.path.join(cls.directory, name)
        with open(path, "w", newline="") as file:
            file.write(content)
        return path

    def upstream_count(self):
        return len(self.upstream.requests())

    def ask(self, message):
        response = self.proxy.query(message, timeout=3)
        self.assertIsNotNone(response, "no response")
        return response

    def assert_blocked(self, message):
        before = self.upstream_count()
        response = self.ask(message)
        self.assertEqual(rcode_of(response), NXDOMAIN)
        self.assertEqual(self.upstream_count(), before, "a blocked name must not reach the upstream")
        return response

    def assert_forwarded(self, message):
        before = self.upstream_count()
        response = self.ask(message)
        self.assertEqual(self.upstream_count(), before + 1, "forwarded to the upstream")
        self.assertEqual(response, build_answer(message))

    # --- matching

    def test_blocked_names(self):
        for index, name in enumerate(BLOCKED_NAMES):
            with self.subTest(name=name):
                self.assert_blocked(build_query(0x1000 + index, name))

    def test_allowed_names(self):
        for index, name in enumerate(ALLOWED_NAMES):
            with self.subTest(name=name):
                self.assert_forwarded(build_query(0x2000 + index, name))

    def test_blocked_for_every_type(self):
        for qtype in (1, 28, 15, 16, 65, 255, 6):
            self.assert_blocked(message_with("ads.example.com", qtype=qtype))

    def test_dot_inside_label_is_not_a_boundary(self):
        # "x.ads" is one label: the name is below example.com, not below ads.example.com
        message = header() + raw_name(b"x.ads", b"example", b"com") + struct.pack("!HH", 1, 1)
        self.assert_forwarded(message)
        # "a.b" is one label below ads.example.com: blocked
        message = header() + raw_name(b"a.b", b"ads", b"example", b"com") + struct.pack("!HH", 1, 1)
        self.assert_blocked(message)

    def test_other_characters_in_lower_labels(self):
        message = header() + raw_name(b"we ird", b"ads", b"example", b"com") + struct.pack("!HH", 1, 1)
        self.assert_blocked(message)

    # --- response and log

    def test_response_format(self):
        for opt in (True, False):
            query = message_with("ads.example.com", qtype=28, opt=opt)
            self.assert_built(query, self.assert_blocked(query), NXDOMAIN, with_question=True, with_opt=opt)

    def test_blocked_over_tcp(self):
        query = message_with("tcp.ads.example.com", opt=False)
        before = self.upstream_count()
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=3) as sock:
            sock.sendall(frame(query))
            response = receive_message(sock)
        self.assert_built(query, response, NXDOMAIN, with_question=True, with_opt=False)
        self.assertEqual(self.upstream_count(), before)

    def test_log_line(self):
        before = len(self.proxy.stdout_lines)
        self.assert_blocked(message_with("Log.ADS.example.com", qtype=28))
        # the line is written after the response is sent and lines of earlier queries may still
        # be arriving, so it is found by its name, not by its position (as the assignment's tests do)
        deadline = time.monotonic() + 2
        lines = []
        while not lines and time.monotonic() < deadline:
            lines = [line for line in self.proxy.stdout_lines[before:] if " log.ads.example.com. " in line]
            time.sleep(0.02)
        self.assertEqual(len(lines), 1, self.proxy.stdout_lines)
        self.assertEqual(lines[0].split(" ")[2:], ["log.ads.example.com.", "AAAA", "blocked", "NXDOMAIN"])

    def test_invalid_query_not_blocked(self):
        # steps 3-8 come first: a blocked name with QCLASS CH is invalid, not blocked
        response = self.ask(message_with("ads.example.com", qclass=3))
        self.assertEqual(rcode_of(response), 4)


class BlocklistFileTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.directory)

    def write_file(self, content, name="list.txt"):
        path = os.path.join(self.directory, name)
        with open(path, "w", newline="") as file:
            file.write(content)
        return path

    def run_proxy(self, *paths):
        args = [PROXY, "-u", "https://dns.example/dns-query", "-p", "5399", "-a", "127.0.0.1"]
        for path in paths:
            args += ["-b", path]
        return subprocess.run(args, capture_output=True, timeout=5)

    def assert_start_up_error(self, path, line_number):
        result = self.run_proxy(path)
        self.assertEqual(result.returncode, 78, result.stderr)
        stderr = result.stderr.decode()
        self.assertTrue(stderr.startswith("%s:%d: " % (path, line_number)), stderr)
        self.assertNotIn("listening on", stderr, "nothing is served after an error")
        self.assertEqual(result.stdout, b"")

    def test_format_errors(self):
        cases = [
            ("good.example\nbad..example\n", 2),
            ("a" * 64 + ".example\n", 1),
            ("# c\n\nads.example.com 1.2.3.4 a:b.example\n", 3),
            ("ok.example\r\nbad!.example\r\n", 2),
            (".\n", 1),
            (".leading.example\n", 1),
            ("trailing.example..\n", 1),
            ("ads.example.com\n" + ".".join(["a" * 50] * 5) + "\n", 2),  # 254 characters
            ("0.0.0.0 ads.example.com café.example\n", 1),
            ("ads.example.com\n\x00bad\n", 2),
        ]
        for content, line_number in cases:
            with self.subTest(content=content[:40]):
                self.assert_start_up_error(self.write_file(content), line_number)

    def test_name_of_253_characters_accepted(self):
        name = ".".join(["a" * 63] * 3 + ["a" * 61])
        self.assertEqual(len(name), 253)
        path = self.write_file(name + ".\n")
        with self.assertRaises(subprocess.TimeoutExpired):  # starts and keeps running
            subprocess.run([PROXY, "-u", "https://dns.example", "-p", "5398", "-a", "127.0.0.1", "-b", path],
                           capture_output=True, timeout=1)

    def test_missing_file_and_directory(self):
        missing = os.path.join(self.directory, "missing.txt")
        self.assert_start_up_error(missing, 0)
        self.assert_start_up_error(self.directory, 0)

    def test_error_in_second_file(self):
        good = self.write_file("ads.example.com\n", "good.txt")
        bad = self.write_file("x\ny\nbad_name!\n", "bad.txt")
        result = self.run_proxy(good, bad)
        self.assertEqual(result.returncode, 78)
        self.assertTrue(result.stderr.decode().startswith("%s:3: " % bad), result.stderr)

    def test_200000_entries_load_fast_and_match(self):
        path = os.path.join(self.directory, "big.txt")
        with open(path, "w", newline="") as file:
            file.write("# generated\r\n127.0.0.1 localhost\r\n")
            for index in range(100000):
                if index % 2 == 0:
                    file.write("ads%d.example%d.com\r\n" % (index, index % 97))
                else:
                    file.write("0.0.0.0 tracker%d.example.net telemetry%d.example.org # c\r\n" % (index, index))
        upstream = TestUpstream()
        start = time.monotonic()
        proxy = Proxy(upstream.url(), extra_args=["-b", path])
        try:
            self.assertLess(time.monotonic() - start, 5.0, "start-up within 5 s")
            for name in ("ads99998.example88.com", "x.tracker99999.example.net", "telemetry1.example.org"):
                self.assertEqual(rcode_of(proxy.query(build_query(0x3000, name))), NXDOMAIN, name)
            self.assertEqual(rcode_of(proxy.query(build_query(0x3001, "ads99999.example0.com"))), 0)
            self.assertEqual(len(upstream.requests()), 1)
        finally:
            proxy.stop()
            upstream.close()


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
