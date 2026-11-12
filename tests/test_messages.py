#!/usr/bin/env python3
# Created with AI assistance (Claude, Anthropic).
"""
Message processing tests of isa-dnsproxy: checks 1-8 in the required order, responses built
by the proxy (flags, question, OPT) and truncation of UDP responses.

Run: python3 tests/test_messages.py (from the repository root, after `make`).
"""

import os
import socket
import struct
import sys
import unittest

from test_forwarding import (PROXY, UPSTREAM_OPT, Proxy, TestUpstream, build_answer, build_big_answer,
                             build_query, encode_name, rcode_of)
from test_tcp import frame, receive_message

TYPE_OPT = 41
TYPE_ANY = 255
TYPE_HTTPS = 65
TYPE_AXFR = 252
TYPE_IXFR = 251
CLASS_CH = 3
CLASS_ANY = 255

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5

# Header byte 2: QR OPCODE(4) AA TC RD, byte 3: RA Z AD CD RCODE(4)
FLAG_RD = 0x0100
FLAG_CD = 0x0010


def header(query_id=0x4242, flags=FLAG_RD, qdcount=1, ancount=0, nscount=0, arcount=0):
    return struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)


def question(name="example.com", qtype=1, qclass=1):
    return encode_name(name) + struct.pack("!HH", qtype, qclass)


def opt_record(payload=1232, version=0, owner=b"\x00", options=b""):
    ttl = version << 16  # extended RCODE (8 bits) | version (8 bits) | flags (16 bits)
    return owner + struct.pack("!HHIH", TYPE_OPT, payload, ttl, len(options)) + options


def a_record(owner=b"\xc0\x0c"):
    return owner + struct.pack("!HHIH", 1, 1, 300, 4) + b"\x01\x02\x03\x04"


def message_with(qname="example.com", qtype=1, qclass=1, opt=True, query_id=0x4242, flags=FLAG_RD):
    body = question(qname, qtype, qclass)
    arcount = 0
    if opt:
        body += opt_record()
        arcount = 1
    return header(query_id, flags, 1, 0, 0, arcount) + body


def bare_opt_ok(record):
    """Bare OPT of the proxy: root owner, type OPT, payload >= 1232, version 0, no options."""
    if len(record) != 11 or record[0] != 0:
        return False
    rtype, payload, ttl, rdlength = struct.unpack("!HHIH", record[1:11])
    return rtype == TYPE_OPT and payload >= 1232 and (ttl >> 16) & 0xFF == 0 and rdlength == 0


class MessageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = TestUpstream()
        cls.proxies = {}

    @classmethod
    def tearDownClass(cls):
        for proxy in cls.proxies.values():
            proxy.stop()
        cls.upstream.close()

    def proxy(self, path="/dns-query"):
        # one proxy per upstream path, shared by the tests of this class
        if path not in self.proxies:
            self.proxies[path] = Proxy(self.upstream.url(path))
        return self.proxies[path]

    def ask(self, message, path="/dns-query"):
        response = self.proxy(path).query(message, timeout=3)
        self.assertIsNotNone(response, "no response")
        return response

    def ask_tcp(self, message, path="/dns-query"):
        with socket.create_connection(("127.0.0.1", self.proxy(path).port), timeout=3) as sock:
            sock.sendall(frame(message))
            return receive_message(sock)

    def upstream_count(self):
        return len(self.upstream.requests())

    def assert_built(self, query, response, rcode, with_question, with_opt):
        """A response built by the proxy (assignment, section Responses)."""
        query_flags = struct.unpack("!H", query[2:4])[0]
        query_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", response[:12])
        self.assertEqual(query_id, struct.unpack("!H", query[:2])[0], "client ID")
        self.assertTrue(flags & 0x8000, "QR = 1")
        self.assertEqual(flags & 0x7800, query_flags & 0x7800, "OPCODE copied")
        self.assertFalse(flags & 0x0400, "AA = 0")
        self.assertFalse(flags & 0x0200, "TC = 0")
        self.assertEqual(flags & FLAG_RD, query_flags & FLAG_RD, "RD copied")
        self.assertTrue(flags & 0x0080, "RA = 1")
        self.assertFalse(flags & 0x0060, "Z = AD = 0")
        self.assertEqual(flags & FLAG_CD, query_flags & FLAG_CD, "CD copied")
        self.assertEqual(flags & 0x000F, rcode, "RCODE")
        self.assertEqual((ancount, nscount), (0, 0))
        position = 12
        if with_question:
            self.assertEqual(qdcount, 1)
            question_length = len(question_bytes(query))
            self.assertEqual(response[12:12 + question_length], question_bytes(query), "question byte-for-byte")
            position += question_length
        else:
            self.assertEqual(qdcount, 0, "QDCOUNT 0 when the question was not parsed")
        if with_opt:
            self.assertEqual(arcount, 1)
            self.assertTrue(bare_opt_ok(response[position:position + 11]), "bare OPT")
            position += 11
        else:
            self.assertEqual(arcount, 0, "no OPT")
        self.assertEqual(len(response), position, "nothing else in the response")

    def assert_rejected(self, query, rcode, with_question, with_opt):
        before = self.upstream_count()
        self.assert_built(query, self.ask(query), rcode, with_question, with_opt)
        self.assertEqual(self.upstream_count(), before, "an invalid query must not reach the upstream")

    def assert_forwarded(self, query):
        before = self.upstream_count()
        response = self.ask(query)
        self.assertEqual(self.upstream_count(), before + 1, "forwarded to the upstream")
        self.assertEqual(rcode_of(response), NOERROR)
        return response

    # --- step 3: OPCODE

    def test_opcode_not_query_notimp(self):
        for opcode in (1, 2, 4, 5, 15):  # IQUERY, STATUS, NOTIFY, UPDATE, unassigned
            query = message_with(flags=FLAG_RD | (opcode << 11))
            self.assert_rejected(query, NOTIMP, with_question=False, with_opt=False)

    def test_opcode_checked_before_qdcount(self):
        query = header(flags=2 << 11, qdcount=0)
        self.assert_rejected(query, NOTIMP, with_question=False, with_opt=False)

    # --- step 4: QDCOUNT

    def test_qdcount_zero_formerr(self):
        self.assert_rejected(header(qdcount=0), FORMERR, with_question=False, with_opt=False)
        self.assert_rejected(header(qdcount=0, arcount=1) + opt_record(), FORMERR, False, False)

    def test_qdcount_two_formerr(self):
        query = header(qdcount=2) + question("a.example") + question("b.example")
        self.assert_rejected(query, FORMERR, with_question=False, with_opt=False)

    # --- step 5: the question

    def test_label_over_63_octets_formerr(self):
        query = header() + b"\x40" + b"a" * 64 + b"\x00" + struct.pack("!HH", 1, 1)
        self.assert_rejected(query, FORMERR, with_question=False, with_opt=False)

    def test_reserved_label_type_formerr(self):
        query = header() + b"\xbf" + b"a" * 20 + b"\x00" + struct.pack("!HH", 1, 1)
        self.assert_rejected(query, FORMERR, with_question=False, with_opt=False)

    def test_compression_pointer_in_question_formerr(self):
        query = header() + b"\x03www\xc0\x0c" + struct.pack("!HH", 1, 1)
        self.assert_rejected(query, FORMERR, with_question=False, with_opt=False)

    def test_name_over_255_octets_formerr(self):
        name = ".".join(["a" * 63] * 4)  # 4 * 64 + 1 = 257 octets
        query = header() + encode_name(name) + struct.pack("!HH", 1, 1)
        self.assert_rejected(query, FORMERR, with_question=False, with_opt=False)

    def test_name_of_255_octets_accepted(self):
        name = ".".join(["a" * 63] * 3 + ["a" * 61])  # 3 * 64 + 62 + 1 = 255 octets
        self.assertEqual(len(encode_name(name)), 255)
        self.assert_forwarded(message_with(name))

    def test_truncated_question_formerr(self):
        full = header() + question("cut.example")
        for length in (13, 16, len(full) - 3, len(full) - 1):  # in the name, in QTYPE / QCLASS
            self.assert_rejected(full[:length], FORMERR, with_question=False, with_opt=False)

    def test_root_name_forwarded(self):
        self.assert_forwarded(header() + b"\x00" + struct.pack("!HH", 2, 1))  # . NS

    # --- step 6: the other sections and OPT

    def test_opt_in_answer_section_formerr(self):
        query = header(ancount=1) + question("optan.example") + opt_record()
        self.assert_rejected(query, FORMERR, with_question=True, with_opt=False)

    def test_two_opt_records_formerr(self):
        query = header(arcount=2) + question("twoopt.example") + opt_record() + opt_record()
        self.assert_rejected(query, FORMERR, with_question=True, with_opt=False)

    def test_opt_with_non_root_owner_formerr(self):
        query = header(arcount=1) + question("owner.example") + opt_record(owner=b"\xc0\x0c")
        self.assert_rejected(query, FORMERR, with_question=True, with_opt=False)

    def test_sections_that_cannot_be_skipped_formerr(self):
        base = question("skip.example")
        cases = [
            header(arcount=1) + base,                              # record missing
            header(arcount=2) + base + opt_record(),               # second record missing
            header(arcount=1) + base + opt_record()[:-1],          # cut in the fixed part
            header(arcount=1) + base + opt_record(options=b"\x00\x0f\x00\x02\x00\x12")[:-1],  # cut RDATA
            header(nscount=1) + base + b"\x05abc",                 # owner runs past the message
        ]
        for query in cases:
            self.assert_rejected(query, FORMERR, with_question=True, with_opt=False)

    def test_other_records_and_opt_version_not_errors(self):
        cases = [
            header(arcount=1) + question("v1.example") + opt_record(version=1),
            header(arcount=1) + question("opts.example") + opt_record(options=b"\x00\x0a\x00\x08" + b"c" * 8),
            header(arcount=2) + question("extra.example") + a_record() + opt_record(),
            header(ancount=1, nscount=1) + question("an.example") + a_record() + a_record(b"\x00"),
        ]
        for query in cases:
            self.assert_forwarded(query)

    def test_flags_not_errors(self):
        for extra in (0x0200, 0x0400, 0x0080, 0x0020, 0x0040, 0x0010):  # TC AA RA AD Z CD
            self.assert_forwarded(message_with("flags.example", flags=FLAG_RD | extra))

    # --- step 7: QCLASS

    def test_qclass_not_in_notimp(self):
        for qclass in (CLASS_CH, CLASS_ANY, 4):
            self.assert_rejected(message_with("class.example", qclass=qclass, opt=True), NOTIMP, True, True)
            self.assert_rejected(message_with("class.example", qclass=qclass, opt=False), NOTIMP, True, False)

    def test_steps_in_order(self):
        # step 6 before step 7: bad sections with QCLASS CH give FORMERR without OPT
        query = header(ancount=1) + question("order.example", qclass=CLASS_CH) + opt_record()
        self.assert_rejected(query, FORMERR, with_question=True, with_opt=False)
        # step 7 before step 8: CH AXFR gives NOTIMP
        query = message_with("order.example", qtype=TYPE_AXFR, qclass=CLASS_CH)
        self.assert_rejected(query, NOTIMP, with_question=True, with_opt=True)

    # --- step 8: zone transfers

    def test_axfr_ixfr_refused(self):
        for qtype in (TYPE_AXFR, TYPE_IXFR):
            self.assert_rejected(message_with("xfr.example", qtype=qtype, opt=True), REFUSED, True, True)
            self.assert_rejected(message_with("xfr.example", qtype=qtype, opt=False), REFUSED, True, False)

    def test_axfr_over_tcp_refused(self):
        query = message_with("xfr.example", qtype=TYPE_AXFR, opt=False)
        self.assert_built(query, self.ask_tcp(query), REFUSED, with_question=True, with_opt=False)

    def test_any_and_https_forwarded(self):
        for qtype in (TYPE_ANY, TYPE_HTTPS):
            self.assert_forwarded(message_with("types.example", qtype=qtype))

    def test_cd_and_rd_copied(self):
        query = message_with("cd.example", qclass=CLASS_CH, flags=FLAG_CD)  # RD = 0, CD = 1
        self.assert_rejected(query, NOTIMP, with_question=True, with_opt=True)

    # --- SERVFAIL built by the proxy

    def test_servfail_carries_question_and_opt(self):
        for opt in (True, False):
            query = message_with("servfail.example", opt=opt)
            self.assert_built(query, self.ask(query, "/status-500"), SERVFAIL, with_question=True, with_opt=opt)

    # --- truncation of UDP responses

    def assert_truncated(self, query, response, upstream_message, expected_opt):
        upstream_flags = upstream_message[2:4]
        self.assertEqual(response[:2], query[:2])
        self.assertEqual(response[2], upstream_flags[0] | 0x02, "own header with TC = 1")
        self.assertEqual(response[3], upstream_flags[1], "RCODE and flags kept")
        qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", response[4:12])
        self.assertEqual((qdcount, ancount, nscount), (1, 0, 0))
        question_length = len(question_bytes(query))
        self.assertEqual(response[12:12 + question_length], question_bytes(query))
        rest = response[12 + question_length:]
        if expected_opt is None:
            self.assertEqual(arcount, 0)
            self.assertEqual(rest, b"")
        else:
            self.assertEqual(arcount, 1)
            self.assertEqual(rest, expected_opt)

    def test_large_forwarded_response_truncated_without_opt(self):
        query = message_with("big.example", opt=False)  # dig +noedns
        upstream_message = build_big_answer(query)
        self.assertGreater(len(upstream_message), 512)
        self.assert_truncated(query, self.ask(query, "/big"), upstream_message, None)

    def test_advertised_size_honoured(self):
        upstream_message = build_big_answer(message_with("size.example"))  # about 990 octets
        self.assertTrue(512 < len(upstream_message) < 1232)
        for payload, truncated in ((1232, False), (4096, False), (900, True), (512, True), (100, True)):
            query = header(arcount=1) + question("size.example") + opt_record(payload=payload)
            response = self.ask(query, "/big")
            if truncated:
                self.assertTrue(response[2] & 0x02, "payload %d: TC" % payload)
                self.assertLessEqual(len(response), max(512, payload))
            else:
                self.assertEqual(response, with_query_id(build_big_answer(query), query), "payload %d" % payload)

    def test_size_clamped_to_1232(self):
        query = header(arcount=1) + question("clamp.example") + opt_record(payload=4096)
        upstream_message = build_big_answer(query, count=100)
        self.assertGreater(len(upstream_message), 1232)
        response = self.ask(query, "/big-100")
        self.assertTrue(response[2] & 0x02, "over 1232 octets is truncated even with a larger size")
        self.assertTrue(bare_opt_ok(response[-11:]), "bare OPT when the upstream sent none")

    def test_truncated_response_keeps_upstream_opt(self):
        query = header(arcount=1) + question("keepopt.example") + opt_record(payload=512)
        upstream_message = build_big_answer(query, with_opt=True)
        self.assert_truncated(query, self.ask(query, "/big-opt"), upstream_message, UPSTREAM_OPT)

    def test_truncated_without_query_opt_has_no_opt(self):
        query = message_with("noopt.example", opt=False)
        upstream_message = build_big_answer(query, with_opt=True)
        self.assert_truncated(query, self.ask(query, "/big-opt"), upstream_message, None)

    def test_tcp_never_truncated(self):
        query = message_with("tcpbig.example", opt=False)
        response = self.ask_tcp(query, "/big-100")
        self.assertEqual(response, build_big_answer(query, count=100))

    def test_small_response_not_truncated(self):
        query = message_with("small.example", opt=False)
        self.assertEqual(self.ask(query), build_answer(query))


def question_bytes(message):
    position = 12
    while message[position] != 0:
        position += 1 + message[position]
    return message[12:position + 5]


def with_query_id(message, query):
    return query[:2] + message[2:]


if __name__ == "__main__":
    if not os.access(PROXY, os.X_OK):
        sys.exit("build the proxy first (make)")
    unittest.main(verbosity=2)
