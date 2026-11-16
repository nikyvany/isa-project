#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
Zone tests of isa-dnsproxy: the zone file format (accepted forms and start-up errors),
lookup (nested zones, existing names, ANY, CNAME chains), negative responses with the SOA,
precedence over blocklists, truncation, the query log, and that zone names never reach
the upstream.

Run: python3 tests/test_zones.py (from the repository root, after `make`).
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

from test_forwarding import PROXY, Proxy, TestUpstream, build_answer, build_query
from test_messages import header, question
from test_tcp import frame, receive_message

NOERROR, FORMERR, NXDOMAIN, NOTIMP = 0, 1, 3, 4
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "ANY": 255}
TYPE_NAMES = {value: name for name, value in TYPES.items()}

HOME_ZONE = """\
$ORIGIN home.lan.
$TTL 3600
@       IN SOA   ns1.home.lan. admin.home.lan. 2026091401 7200 3600 1209600 300
@       IN NS    ns1
@       IN MX    10 mail
ns1     IN A     192.168.1.1
router  IN A     192.168.1.1
router  IN AAAA  fd00:cafe::1
        IN MX    20 mail.home.lan.   ; repeats the owner router
nas     IN A     192.168.1.20
nas     IN A     192.168.1.21
mail    60 IN A  192.168.1.25
media   IN CNAME nas
tv      CNAME    media
ext     IN CNAME www.example.com.
dead    IN CNAME nothing
info    IN TXT   "hello ; world"
a.b.deep IN A    10.0.0.1
Upper   in a     10.0.0.2
blocked IN A     10.0.0.3
loop1   IN CNAME loop2
loop2   IN CNAME loop1
self    IN CNAME self
nodata  IN CNAME router
to-sub  IN CNAME host.sub.home.lan.
to-other IN CNAME www.other.test.
to-missing IN CNAME missing.other.test.
c0 IN CNAME c1
c1 IN CNAME c2
c2 IN CNAME c3
c3 IN CNAME c4
c4 IN CNAME c5
c5 IN CNAME c6
c6 IN CNAME c7
c7 IN CNAME c8
c8 IN CNAME c9
c9 IN A 10.9.9.9
d0 IN CNAME d1
d1 IN CNAME d2
d2 IN CNAME d3
d3 IN CNAME d4
d4 IN CNAME d5
d5 IN CNAME d6
d6 IN CNAME d7
d7 IN CNAME d8
d8 IN CNAME d9
d9 IN CNAME d10
d10 IN A 10.10.10.10
"""

# nested zone, SOA first without $ORIGIN, CRLF, comments, lower-case mnemonics
SUB_ZONE = (
    "; no $ORIGIN: the SOA owner is the origin\r\n"
    "sub.home.lan. 7200 in soa ns.sub.home.lan. hostmaster.sub.home.lan. 1 2 3 4 3600\r\n"
    "\r\n"
    "host 120 a 172.16.0.1\r\n"
    "@ 120 a 172.16.0.2\r\n"
)

OTHER_ZONE = """\
$TTL 86400
other.test. IN SOA ns.other.test. admin.other.test. 5 3600 600 86400 900
www 300 IN A 203.0.113.80
www 300 IN A 203.0.113.81
"""

# many records at one name: the response is over 512 octets
BIG_ZONE = "$ORIGIN big.test.\n$TTL 60\n@ SOA ns admin 1 1 1 1 1\n" + "".join(
    "many A 198.51.100.%d\n" % index for index in range(1, 31))


# --------------------------------------------------------------------------- queries and responses

def message_with(qname, qtype=1, qclass=1, opt=True, udp_size=1232, query_id=0x4242):
    message = header(query_id, 0x0100, 1, 0, 0, 1 if opt else 0) + question(qname, qtype, qclass)
    if opt:
        message += b"\x00" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return message



def read_name(message, position):
    """Name at position (compression allowed). Returns (text, position after the name)."""
    labels = []
    end = None
    while True:
        length = message[position]
        if length == 0:
            position += 1
            break
        if length >= 0xC0:
            if end is None:
                end = position + 2
            position = ((length & 0x3F) << 8) | message[position + 1]
            continue
        labels.append(message[position + 1:position + 1 + length].decode())
        position += 1 + length
    if end is None:
        end = position
    return ".".join(labels) + ".", end


def read_rdata(message, position, record_type, length):
    data = message[position:position + length]
    if record_type == 1:
        return socket.inet_ntop(socket.AF_INET, data)
    if record_type == 28:
        return socket.inet_ntop(socket.AF_INET6, data)
    if record_type in (2, 5):
        return read_name(message, position)[0]
    if record_type == 15:
        return "%d %s" % (struct.unpack("!H", data[:2])[0], read_name(message, position + 2)[0])
    if record_type == 6:
        mname, after = read_name(message, position)
        rname, after = read_name(message, after)
        return "%s %s %d %d %d %d %d" % ((mname, rname) + struct.unpack("!IIIII", message[after:after + 20]))
    return data.hex()


class Response:
    def __init__(self, message):
        self.message = message
        (self.id, self.flags, qdcount, ancount, nscount, arcount) = struct.unpack("!HHHHHH", message[:12])
        self.rcode = self.flags & 0x0F
        self.aa = bool(self.flags & 0x0400)
        self.tc = bool(self.flags & 0x0200)
        self.ra = bool(self.flags & 0x0080)
        position = 12
        self.question = None
        if qdcount == 1:
            name, position = read_name(message, position)
            self.question = (name, struct.unpack("!HH", message[position:position + 4]))
            position += 4
        self.sections = []
        for count in (ancount, nscount, arcount):
            records = []
            for _ in range(count):
                owner, position = read_name(message, position)
                record_type, record_class, ttl, length = struct.unpack("!HHIH", message[position:position + 10])
                position += 10
                records.append((owner, TYPE_NAMES.get(record_type, record_type), record_class, ttl,
                                read_rdata(message, position, record_type, length)))
                position += length
            self.sections.append(records)
        self.length = position
        self.answer, self.authority, self.additional = self.sections

    def answer_set(self):
        """Answer records with owners in lower case, without the class (always IN)."""
        return sorted((owner.lower(), record_type, ttl, data) for owner, record_type, _, ttl, data in self.answer)


SOA_HOME = ("home.lan.", "SOA", 300, "ns1.home.lan. admin.home.lan. 2026091401 7200 3600 1209600 300")


# --------------------------------------------------------------------------- tests

class ZoneTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        cls.upstream = TestUpstream()
        zones = [cls.write_file(name, content) for name, content in (
            ("home.lan.zone", HOME_ZONE), ("sub.zone", SUB_ZONE), ("other.zone", OTHER_ZONE), ("big.zone", BIG_ZONE))]
        blocklist = cls.write_file("ads.txt", "blocked.home.lan\nlan\nads.example.com\n")
        args = []
        for path in zones:
            args += ["-z", path]
        cls.proxy = Proxy(cls.upstream.url(), extra_args=args + ["-b", blocklist])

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

    def ask(self, name, qtype="A", opt=True, raw=None):
        """Asks over UDP, checks it was answered locally and authoritatively."""
        query = raw
        if query is None:
            query = message_with(name, qtype=TYPES[qtype], opt=opt)
        before = self.upstream_count()
        message = self.proxy.query(query, timeout=3)
        self.assertIsNotNone(message, "no response")
        self.assertEqual(self.upstream_count(), before, "a zone name must not reach the upstream")
        response = Response(message)
        self.assertTrue(response.aa, "AA = 1")
        self.assertTrue(response.ra, "RA = 1")
        self.assertEqual(response.id, struct.unpack("!H", query[:2])[0])
        self.assertEqual(message[12:12 + len(query_question(query))], query_question(query), "question copied")
        self.assertEqual(response.length, len(message), "nothing after the records")
        return response

    def assert_positive(self, response, expected):
        self.assertEqual(response.rcode, NOERROR)
        self.assertEqual(response.answer_set(), sorted(expected))
        self.assertEqual(response.authority, [])

    def assert_negative(self, response, rcode, soa=SOA_HOME, answer=()):
        self.assertEqual(response.rcode, rcode)
        self.assertEqual(response.answer_set(), sorted(answer))
        self.assertEqual([(o.lower(), t, ttl, d) for o, t, c, ttl, d in response.authority], [soa])

    # --- positive answers

    def test_a_records(self):
        self.assert_positive(self.ask("router.home.lan"), [("router.home.lan.", "A", 3600, "192.168.1.1")])
        self.assert_positive(self.ask("nas.home.lan"), [("nas.home.lan.", "A", 3600, "192.168.1.20"),
                                                        ("nas.home.lan.", "A", 3600, "192.168.1.21")])

    def test_other_mandatory_types(self):
        self.assert_positive(self.ask("router.home.lan", "AAAA"), [("router.home.lan.", "AAAA", 3600, "fd00:cafe::1")])
        self.assert_positive(self.ask("router.home.lan", "MX"), [("router.home.lan.", "MX", 3600, "20 mail.home.lan.")])
        self.assert_positive(self.ask("home.lan", "MX"), [("home.lan.", "MX", 3600, "10 mail.home.lan.")])
        self.assert_positive(self.ask("home.lan", "NS"), [("home.lan.", "NS", 3600, "ns1.home.lan.")])
        self.assert_positive(self.ask("home.lan", "SOA"), [("home.lan.", "SOA", 3600, SOA_HOME[3])])

    def test_ttls_returned_unchanged(self):
        self.assert_positive(self.ask("mail.home.lan"), [("mail.home.lan.", "A", 60, "192.168.1.25")])
        self.assert_positive(self.ask("host.sub.home.lan"), [("host.sub.home.lan.", "A", 120, "172.16.0.1")])

    def test_any_returns_every_record_set(self):
        self.assert_positive(self.ask("router.home.lan", "ANY"), [
            ("router.home.lan.", "A", 3600, "192.168.1.1"), ("router.home.lan.", "AAAA", 3600, "fd00:cafe::1"),
            ("router.home.lan.", "MX", 3600, "20 mail.home.lan.")])

    def test_case_insensitive_and_owner_keeps_query_case(self):
        response = self.ask("ROUTER.Home.LAN")
        self.assert_positive(response, [("router.home.lan.", "A", 3600, "192.168.1.1")])
        self.assertEqual(response.answer[0][0], "ROUTER.Home.LAN.")
        self.assert_positive(self.ask("upper.home.lan"), [("upper.home.lan.", "A", 3600, "10.0.0.2")])

    def test_trailing_dot_in_query(self):
        self.assert_positive(self.ask("router.home.lan."), [("router.home.lan.", "A", 3600, "192.168.1.1")])

    # --- negative answers

    def test_nxdomain_with_soa(self):
        for name in ("nope.home.lan", "x.router.home.lan", "c.deep.home.lan", "x.a.b.deep.home.lan"):
            with self.subTest(name=name):
                self.assert_negative(self.ask(name), NXDOMAIN)

    def test_nodata_with_soa(self):
        self.assert_negative(self.ask("router.home.lan", "TXT"), NOERROR)
        self.assert_negative(self.ask("ns1.home.lan", "AAAA"), NOERROR)

    def test_empty_non_terminals_exist(self):
        for name in ("b.deep.home.lan", "deep.home.lan"):
            for qtype in ("A", "ANY"):
                with self.subTest(name=name, qtype=qtype):
                    self.assert_negative(self.ask(name, qtype), NOERROR)

    def test_skipped_type_owner_exists(self):
        self.assert_negative(self.ask("info.home.lan", "TXT"), NOERROR)
        self.assert_negative(self.ask("info.home.lan", "A"), NOERROR)
        warnings = [line for line in self.proxy.stderr_lines if "warning" in line]
        self.assertTrue(any(line.startswith(os.path.join(self.directory, "home.lan.zone") + ":17: ")
                            and "TXT" in line for line in warnings), warnings)

    def test_soa_ttl_is_minimum_of_ttl_and_minimum(self):
        # home.lan: TTL 3600, MINIMUM 300 -> 300; sub: TTL 7200, MINIMUM 3600 -> 3600
        self.assert_negative(self.ask("nope.home.lan"), NXDOMAIN)
        response = self.ask("nope.sub.home.lan")
        self.assertEqual(response.rcode, NXDOMAIN)
        self.assertEqual(response.authority[0][:4], ("sub.home.lan.", "SOA", 1, 3600), "class IN")
        # other.test: TTL 86400, MINIMUM 900 -> 900
        self.assertEqual(self.ask("nope.other.test").authority[0][3], 900)

    # --- nested zones, blocklists

    def test_longest_apex_wins(self):
        self.assert_positive(self.ask("sub.home.lan"), [("sub.home.lan.", "A", 120, "172.16.0.2")])
        response = self.ask("nope.sub.home.lan")
        self.assertEqual(response.authority[0][0], "sub.home.lan.")

    def test_zone_wins_over_blocklist(self):
        # blocked.home.lan and "lan" are on the blocklist, both are in a loaded zone
        self.assert_positive(self.ask("blocked.home.lan"), [("blocked.home.lan.", "A", 3600, "10.0.0.3")])
        self.assert_negative(self.ask("x.blocked.home.lan"), NXDOMAIN)

    def test_names_outside_zones_still_blocked_or_forwarded(self):
        before = self.upstream_count()
        response = self.proxy.query(build_query(0x5151, "other.lan"), timeout=3)
        self.assertEqual(response[3] & 0x0F, NXDOMAIN, "blocked by the entry 'lan'")
        self.assertFalse(response[2] & 0x04, "not authoritative")
        query = build_query(0x5152, "www.example.org")
        self.assertEqual(self.proxy.query(query, timeout=3), build_answer(query))
        self.assertEqual(self.upstream_count(), before + 1)

    # --- CNAME

    def test_cname_chain_inside_zone(self):
        self.assert_positive(self.ask("media.home.lan"), [
            ("media.home.lan.", "CNAME", 3600, "nas.home.lan."),
            ("nas.home.lan.", "A", 3600, "192.168.1.20"), ("nas.home.lan.", "A", 3600, "192.168.1.21")])
        response = self.ask("tv.home.lan")
        self.assertEqual([record[1] for record in response.answer], ["CNAME", "CNAME", "A", "A"], "CNAMEs first")

    def test_cname_or_any_query_returns_only_the_cname(self):
        for qtype in ("CNAME", "ANY"):
            with self.subTest(qtype=qtype):
                self.assert_positive(self.ask("media.home.lan", qtype),
                                     [("media.home.lan.", "CNAME", 3600, "nas.home.lan.")])

    def test_cname_to_name_without_type(self):
        self.assert_negative(self.ask("nodata.home.lan", "TXT"), NOERROR,
                             answer=[("nodata.home.lan.", "CNAME", 3600, "router.home.lan.")])

    def test_cname_to_missing_name(self):
        self.assert_negative(self.ask("dead.home.lan"), NXDOMAIN,
                             answer=[("dead.home.lan.", "CNAME", 3600, "nothing.home.lan.")])

    def test_cname_to_other_zone(self):
        self.assert_positive(self.ask("to-sub.home.lan"), [
            ("to-sub.home.lan.", "CNAME", 3600, "host.sub.home.lan."),
            ("host.sub.home.lan.", "A", 120, "172.16.0.1")])
        self.assert_positive(self.ask("to-other.home.lan"), [
            ("to-other.home.lan.", "CNAME", 3600, "www.other.test."),
            ("www.other.test.", "A", 300, "203.0.113.80"), ("www.other.test.", "A", 300, "203.0.113.81")])
        # the last name decides, its zone gives the SOA
        response = self.ask("to-missing.home.lan")
        self.assertEqual(response.rcode, NXDOMAIN)
        self.assertEqual(response.authority[0][:2], ("other.test.", "SOA"))

    def test_cname_outside_zones_ends_chain(self):
        before = self.upstream_count()
        self.assert_positive(self.ask("ext.home.lan"), [("ext.home.lan.", "CNAME", 3600, "www.example.com.")])
        self.assertEqual(self.upstream_count(), before, "the target is not resolved upstream")

    def test_cname_loop(self):
        self.assert_positive(self.ask("loop1.home.lan"), [
            ("loop1.home.lan.", "CNAME", 3600, "loop2.home.lan."), ("loop2.home.lan.", "CNAME", 3600, "loop1.home.lan.")])
        self.assert_positive(self.ask("self.home.lan"), [("self.home.lan.", "CNAME", 3600, "self.home.lan.")])

    def test_cname_hop_limit(self):
        # c0 -> ... -> c9 (A): 9 CNAMEs, the first and 8 hops, then the A record
        response = self.ask("c0.home.lan")
        self.assertEqual([record[1] for record in response.answer], ["CNAME"] * 9 + ["A"])
        self.assertEqual(response.rcode, NOERROR)
        # d0 -> ... -> d10: the chain stops after 9 CNAMEs with NOERROR and no SOA
        response = self.ask("d0.home.lan")
        self.assertEqual([record[1] for record in response.answer], ["CNAME"] * 9)
        self.assertEqual(response.rcode, NOERROR)
        self.assertEqual(response.authority, [])

    # --- format of the response, transports, log

    def test_opt_echoed(self):
        response = self.ask("router.home.lan", opt=True)
        self.assertEqual(response.additional, [(".", 41, 1232, 0, "")])
        response = self.ask("router.home.lan", opt=False)
        self.assertEqual(response.additional, [])

    def test_flags(self):
        query = build_query(0x7777, "router.home.lan", rd=False, cd=True)
        response = self.ask(None, raw=query)
        self.assertFalse(response.flags & 0x0100, "RD copied")
        self.assertTrue(response.flags & 0x0010, "CD copied")
        self.assertFalse(response.flags & 0x0060, "Z = AD = 0")

    def test_truncated_over_udp(self):
        for opt, size in ((False, 512), (True, 512)):
            query = message_with("many.big.test", opt=opt, udp_size=size)
            response = self.ask(None, raw=query)
            self.assertTrue(response.tc, "TC = 1")
            self.assertEqual(response.answer, [])
            self.assertEqual(response.authority, [])
            self.assertLessEqual(len(response.message), 512)
        # a larger buffer: 30 records fit into 1232 octets
        response = self.ask(None, raw=message_with("many.big.test", opt=True, udp_size=1232))
        self.assertFalse(response.tc)
        self.assertEqual(len(response.answer), 30)

    def test_full_answer_over_tcp(self):
        query = message_with("many.big.test", opt=False)
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=3) as sock:
            sock.sendall(frame(query))
            response = Response(receive_message(sock))
        self.assertFalse(response.tc)
        self.assertTrue(response.aa)
        self.assertEqual(len(response.answer), 30)

    def test_log_line(self):
        for name, qtype, rcode in (("Router.home.lan", "AAAA", "NOERROR"), ("nope.home.lan", "MX", "NXDOMAIN")):
            before = len(self.proxy.stdout_lines)
            self.ask(name, qtype)
            # found by name, not by position: lines of earlier queries may still be arriving
            needle = " %s. %s " % (name.lower(), qtype)
            deadline = time.monotonic() + 2
            lines = []
            while not lines and time.monotonic() < deadline:
                lines = [line for line in self.proxy.stdout_lines[before:] if needle in line]
                time.sleep(0.02)
            self.assertEqual(len(lines), 1, self.proxy.stdout_lines)
            self.assertEqual(lines[0].split(" ")[2:], [name.lower() + ".", qtype, "local", rcode])

    def test_invalid_query_before_zone(self):
        response = self.proxy.query(message_with("router.home.lan", qclass=3), timeout=3)
        self.assertEqual(response[3] & 0x0F, NOTIMP)
        self.assertFalse(response[2] & 0x04, "AA = 0")

    def test_answered_fast(self):
        self.ask("router.home.lan")
        start = time.monotonic()
        self.ask("router.home.lan")
        self.assertLess(time.monotonic() - start, 0.2)


def query_question(query):
    position = 12
    while query[position] != 0:
        position += 1 + query[position]
    return query[12:position + 5]


class ZoneFileTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.directory)

    def write_file(self, content, name="zone.txt"):
        path = os.path.join(self.directory, name)
        with open(path, "w", newline="") as file:
            file.write(content)
        return path

    def run_proxy(self, *paths, timeout=5):
        args = [PROXY, "-u", "https://dns.example/dns-query", "-p", "5397", "-a", "127.0.0.1"]
        for path in paths:
            args += ["-z", path]
        return subprocess.run(args, capture_output=True, timeout=timeout)

    def assert_start_up_error(self, paths, error_path, line_number):
        result = self.run_proxy(*paths)
        self.assertEqual(result.returncode, 78, result.stderr)
        stderr = result.stderr.decode()
        self.assertTrue(stderr.startswith("%s:%d: " % (error_path, line_number)), stderr)
        self.assertNotIn("listening on", stderr, "nothing is served after an error")
        self.assertEqual(result.stdout, b"")

    def assert_starts(self, content):
        path = self.write_file(content)
        with self.assertRaises(subprocess.TimeoutExpired, msg=content):  # starts and keeps running
            self.run_proxy(path, timeout=0.7)

    def test_format_errors(self):
        head = "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5\n"
        cases = [
            ("$ORIGIN z.test.\n$TTL 60\nwww A 1.2.3.4\n", 3),                       # no SOA
            ("", 0),                                                                 # empty file
            (head + "@ SOA ns admin 1 2 3 4 5\n", 4),                                # second SOA
            ("$ORIGIN z.test.\n$TTL 60\nwww SOA ns admin 1 2 3 4 5\n", 3),          # SOA owner not origin
            (head + "www.other.test. A 1.2.3.4\n", 4),                               # owner outside
            (head + "www FOO 1.2.3.4\n", 4),                                         # unknown type
            (head + "www TYPE54321 abc\n", 4),                                       # unregistered TYPE<n>
            (head + "www A 1.2.3\n", 4),
            (head + "www A 1.2.3.4 5.6.7.8\n", 4),                                   # extra field
            (head + "www A\n", 4),
            (head + "www AAAA fd00::1::2\n", 4),
            (head + "www AAAA fe80::1%en0\n", 4),
            (head + "www MX 65536 mail\n", 4),
            (head + "www MX mail\n", 4),
            (head + "www NS bad!name\n", 4),
            (head + "www CNAME a..b\n", 4),
            ("$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4\n", 3),              # 6 SOA fields
            ("$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 4294967296 2 3 4 5\n", 3),   # counter too big
            ("$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 2147483648\n", 3),   # minimum too big
            (head + "www 2147483648 A 1.2.3.4\n", 4),                                # TTL too big
            (head + "www 1h A 1.2.3.4\n", 4),                                        # unit suffix
            (head + "www IN 60 A 1.2.3.4\n", 4),                                     # wrong order
            (head + "www CH A 1.2.3.4\n", 4),                                        # other class
            ("$ORIGIN z.test.\n@ 60 SOA ns admin 1 2 3 4 5\nwww A 1.2.3.4\n", 3),   # no TTL, no $TTL
            (head + "www 60 A 1.2.3.4\nwww 61 A 1.2.3.5\n", 5),                      # RFC 2181
            (head + "www CNAME a\nwww A 1.2.3.4\n", 5),                              # CNAME + other
            (head + "www A 1.2.3.4\nwww CNAME a\n", 5),                              # other + CNAME
            (head + "www CNAME a\nwww CNAME b\n", 5),
            (head + "www CNAME a\nwww TXT \"x\"\n", 5),                              # also a skipped one
            (head + "@ CNAME a\n", 4),                                               # apex has the SOA
            (" A 1.2.3.4\n", 1),                                                     # first record no owner
            ("$TTL 60\nwww.z.test. A 1.2.3.4\n", 2),                                 # no $ORIGIN, not SOA
            ("$TTL 60\nz @ SOA ns admin 1 2 3 4 5\n", 2),
            ("$TTL 60\nz.test SOA ns admin 1 2 3 4 5\n", 2),                         # relative SOA owner
            ("$ORIGIN z.test\n", 1),                                                 # relative $ORIGIN
            ("$ORIGIN z.test. extra\n", 1),
            (head + "$ORIGIN z.test.\n", 4),                                         # after a record
            ("$ORIGIN z.test.\n$ORIGIN y.test.\n", 2),                               # twice
            ("$TTL 1h\n", 1),
            ("$TTL\n", 1),
            (head + "$INCLUDE other.zone\n", 4),
            (head + "www.\n", 4),                                                    # missing type
            (head + "w\x00w A 1.2.3.4\n", 4),                                        # NUL byte
            (head + "%s A 1.2.3.4\n" % ("a" * 64), 4),                               # label too long
            (head + "%s A 1.2.3.4\n" % ".".join(["a" * 60] * 5), 4),                 # name over 255
            (head + "www A 1.2.3.4 (\n", 4),                                         # parentheses
        ]
        for content, line_number in cases:
            with self.subTest(content=content[-40:]):
                path = self.write_file(content)
                self.assert_start_up_error([path], path, line_number)

    def test_accepted_forms(self):
        cases = [
            "$ORIGIN z.test.\n$TTL 60\n@ IN SOA ns admin 0 4294967295 0 0 2147483647\n",
            "z.test. 60 IN SOA ns.z.test. admin.z.test. 1 2 3 4 5\nwww 60 IN A 1.2.3.4\n",
            "$TTL 0\nz.test. SOA ns admin 1 2 3 4 5\n\tA 1.2.3.4\n",           # owner repeated after tab
            "$ORIGIN z.test.\n$TTL 60\n@ soa ns admin 1 2 3 4 5\nwww in aaaa ::ffff:1.2.3.4\n",
            "$origin z.test.\n$ttl 60\n@ SOA ns admin 1 2 3 4 5\n",
            "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5 ; comment\n; only a comment\n   \n",
            "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5\nwww A 1.2.3.4\nwww A 1.2.3.4\n",  # duplicate
            "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5\n_srv._tcp SRV 0 0 80 www\n*.w A 1.2.3.4\n",
            "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5\nwww 2147483647 A 1.2.3.4\n$TTL 5\nx A 1.2.3.4\n",
            "$ORIGIN z.test.\n$TTL 60\n@ SOA ns admin 1 2 3 4 5\nwww MX 65535 .\n",          # MX to the root
            "$ORIGIN z.test.\r\n$TTL 60\r\n@ SOA ns admin 1 2 3 4 5\r\nwww A 1.2.3.4",  # CRLF, no final newline
        ]
        for content in cases:
            with self.subTest(content=content):
                self.assert_starts(content)

    def test_same_apex_twice(self):
        first = self.write_file("$TTL 60\nz.test. SOA ns admin 1 2 3 4 5\n", "first.zone")
        second = self.write_file("; second\n$ORIGIN Z.TEST.\n$TTL 60\nwww A 1.2.3.4\n@ SOA ns admin 1 2 3 4 5\n",
                                 "second.zone")
        self.assert_start_up_error([first, second], second, 5)

    def test_nested_apexes_accepted(self):
        first = self.write_file("$TTL 60\nz.test. SOA ns admin 1 2 3 4 5\n", "first.zone")
        second = self.write_file("$TTL 60\nsub.z.test. SOA ns admin 1 2 3 4 5\n", "second.zone")
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_proxy(first, second, timeout=0.7)

    def test_missing_file_and_directory(self):
        missing = os.path.join(self.directory, "missing.zone")
        self.assert_start_up_error([missing], missing, 0)
        self.assert_start_up_error([self.directory], self.directory, 0)

    def test_error_in_second_file(self):
        good = self.write_file("$TTL 60\nz.test. SOA ns admin 1 2 3 4 5\n", "good.zone")
        bad = self.write_file("$TTL 60\ny.test. SOA ns admin 1 2 3 4 5\nwww A 300.1.1.1\n", "bad.zone")
        self.assert_start_up_error([good, bad], bad, 3)

    def test_ten_zone_files_start_fast(self):
        paths = []
        for index in range(10):
            lines = ["$ORIGIN zone%d.test.\n$TTL 300\n@ SOA ns admin 1 2 3 4 5\n" % index]
            lines += ["host%d A 10.%d.%d.%d\n" % (n, index, n // 256, n % 256) for n in range(5000)]
            paths.append(self.write_file("".join(lines), "zone%d.zone" % index))
        upstream = TestUpstream()
        args = []
        for path in paths:
            args += ["-z", path]
        start = time.monotonic()
        proxy = Proxy(upstream.url(), extra_args=args)
        try:
            self.assertLess(time.monotonic() - start, 5.0, "start-up within 5 s")
            response = Response(proxy.query(message_with("host4999.zone9.test", opt=False), timeout=3))
            self.assertEqual(response.answer_set(), [("host4999.zone9.test.", "A", 300, "10.9.19.135")])
        finally:
            proxy.stop()
            upstream.close()


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
