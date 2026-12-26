#!/usr/bin/env python3
"""Tests of predict2.py on small captures made here.

Run: python3 -I -B test2.py
Expected values are worked out by hand from the C source; the line named in
each test is the rule under test."""
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "predict2", os.path.join(HERE, "predict2.py"))
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)

T0 = 1500000000 * 1000000
S = 1000000
A, B = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
F, SY, R, PU, AC, CWR = 1, 2, 4, 8, 16, 128
IDLE, ACTIVE, CLOSED, FORCED = 1, 2, 3, 4


def tcp(sp, dp, seq, flags, data=b"", win=1000, opts=b""):
    return struct.pack(">HHIIBBHHH", sp, dp, seq, 0, (5 + len(opts) // 4) << 4,
                       flags, win, 0, 0) + opts + data


def ip4(src, dst, proto, body, tos=0, ttl=64, ipid=1, off=0, total=None):
    total = 20 + len(body) if total is None else total
    return struct.pack(">BBHHHBBH", 0x45, tos, total, ipid, off, ttl, proto,
                       0) + src + dst + body


def ip6(src, dst, nxt, body, vcf=0x60000000):
    return struct.pack(">IHBB", vcf, len(body), nxt, 64) + src + dst + body


def eth(body, etype=0x0800):
    return bytes(12) + struct.pack(">H", etype) + body


def c2s(seq, flags, data=b"", sp=1111, **ip):
    return eth(ip4(A, B, 6, tcp(sp, 80, seq, flags, data), **ip))


def s2c(seq, flags, data=b"", sp=1111, **ip):
    return eth(ip4(B, A, 6, tcp(80, sp, seq, flags, data), **ip))


def udp(n=0, src=A, dst=B):
    """Filler from its own flow, chosen by n."""
    return eth(ip4(src, dst, 17, struct.pack(">HHHH", 5000 + n, 53, 8, 0)))


def pcap(packets, link=1, tail=b""):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link)]
    for when, data in packets:
        when += T0
        out.append(struct.pack("<IIII", when // S, when % S, len(data),
                               len(data)) + data)
    return b"".join(out) + tail


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(dir=os.path.join(HERE, "work"))
        self.addCleanup(self.dir.cleanup)

    def run_yaf(self, packets, **kw):
        path = os.path.join(self.dir.name, "t.pcap")
        with open(path, "wb") as handle:
            handle.write(pcap(packets, **kw))
        return P.simulate(path)

    def recs(self, packets, proto=6, **kw):
        found = [Rec(r) for r in self.run_yaf(packets, **kw).elements()
                 if r[0][4] == proto]
        return sorted(found, key=lambda r: (r.start, r.end))

    def diff(self, plain, edited):
        return sum((self.run_yaf(edited) - self.run_yaf(plain)).values())


class Rec:
    def __init__(self, r):
        self.key = r[0]
        self.start, self.end, self.oct, self.pkt = r[1:5]
        self.attr, self.reason, self.vlan, self.tos = r[5:9]
        self.start -= T0 // 1000
        self.end -= T0 // 1000
        rest = r[9:]
        self.rpkt = 0
        if rest and rest[0] != "tcp":
            (self.roct, self.rpkt, self.rattr, self.rd, self.rvlan,
             self.rtos) = rest[:6]
            rest = rest[6:]
        if rest:
            self.isn, self.iflags, self.uflags = rest[1:4]
            rest = rest[4:]
            if self.rpkt:
                self.risn, self.riflags, self.ruflags = rest[:3]
                rest = rest[3:]
        self.mptcp = rest[1:] if rest else None


class Teardown(Base):
    def test_fin_close_needs_all_four_marks(self):
        """yaftab.c:2639-2656, 3338: FIN and ACK from both sides."""
        got = self.recs([(0, c2s(1, SY)), (100, s2c(9, SY | AC)),
                         (200, c2s(2, AC)), (300, c2s(2, F | AC)),
                         (400, s2c(10, F | AC)), (5000, c2s(3, AC)),
                         (9000, s2c(11, AC))])
        self.assertEqual([(r.pkt, r.rpkt, r.reason) for r in got],
                         [(4, 2, CLOSED), (1, 0, FORCED)])
        self.assertEqual(got[1].key[0], B)      # late packet starts anew
        self.assertEqual((got[0].rd, got[0].end), (100, 5))

    def test_rst_closes_at_once(self):
        """yaftab.c:2659"""
        got = self.recs([(0, c2s(1, SY)), (1000, s2c(0, R | AC)),
                         (2000, c2s(1, SY))])
        self.assertEqual([(r.pkt, r.rpkt, r.reason) for r in got],
                         [(1, 1, CLOSED), (1, 0, FORCED)])


class Timeouts(Base):
    def test_idle_is_strict(self):
        """yaftime.h:403: later > earlier + timeout"""
        got = self.recs([(0, c2s(1, SY)), (60 * S, c2s(2, AC))])
        self.assertEqual([r.pkt for r in got], [2])
        got = self.recs([(0, c2s(1, SY)), (60 * S + 1, c2s(2, AC))])
        self.assertEqual([(r.pkt, r.reason) for r in got],
                         [(1, IDLE), (1, FORCED)])

    def test_active_is_strict_and_tested_first(self):
        """yaftab.c:3111 before 3140"""
        base = [(0, c2s(1, SY)), (50 * S, c2s(2, AC)), (100 * S, c2s(3, AC))]
        got = self.recs(base + [(120 * S, c2s(4, AC))])
        self.assertEqual([r.pkt for r in got], [4])
        got = self.recs(base + [(120 * S + 1, s2c(4, AC))])
        self.assertEqual([(r.pkt, r.reason) for r in got],
                         [(3, ACTIVE), (1, FORCED)])
        self.assertEqual(got[1].key[0], B)
        got = self.recs([(0, c2s(1, SY)), (130 * S, c2s(2, AC))])
        self.assertEqual(got[0].reason, ACTIVE)

    def test_flush_after_64_packets_makes_it_idle(self):
        """yafcap.c:1199, yaftab.c:3484: the flush runs between batches."""
        fill = [(100 * S + i, udp(0)) for i in range(63)]
        got = self.recs([(0, c2s(1, SY))] + fill + [(130 * S, c2s(2, AC))])
        self.assertEqual(got[0].reason, IDLE)
        fill.pop()
        got = self.recs([(0, c2s(1, SY))] + fill + [(130 * S, c2s(2, AC))])
        self.assertEqual(got[0].reason, ACTIVE)

    def test_flush_waits_five_seconds(self):
        """yaftab.c:3460: a second flush within 5 s does nothing."""
        def capture(last):
            one = [(0, c2s(1, SY))] + [(58 * S, udp(0))] * 63
            return one + [(last, udp(0))] * 64 + [(130 * S, c2s(2, AC))]
        self.assertEqual(self.recs(capture(62 * S))[0].reason, ACTIVE)
        self.assertEqual(self.recs(capture(64 * S))[0].reason, IDLE)


class Clock(Base):
    def test_older_packet_is_dropped_for_all_flows(self):
        """yaftab.c:3007: no --force-read-all, so it is not counted."""
        got = self.recs([(0, c2s(1, SY)), (5000, udp(1)), (4999, c2s(2, AC)),
                         (5000, c2s(2, AC, b"x"))])
        self.assertEqual([(r.pkt, r.oct) for r in got], [(2, 81)])

    def test_delay_hits_the_neighbor_flow(self):
        plain = [(0, c2s(1, SY)), (100, c2s(1, SY, sp=2222)),
                 (5000, c2s(2, AC)), (5500, c2s(2, AC, sp=2222)),
                 (9000, c2s(3, AC)), (9100, c2s(3, AC, sp=2222))]
        late = list(plain)
        late[2] = (6000, plain[2][1])
        self.assertEqual(self.diff(plain, late), 1)

    def test_printed_time_is_milliseconds(self):
        """ipfixDumpPrint.c:719: the microsecond fraction prints as 0."""
        a = [(0, c2s(1, SY)), (5100, c2s(2, AC))]
        self.assertEqual(self.diff(a, [a[0], (5900, a[1][1])]), 0)
        self.assertEqual(self.diff(a, [a[0], (6100, a[1][1])]), 1)

    def test_reverse_delta_is_microseconds(self):
        """yafcore.c:2425"""
        a = [(0, c2s(1, SY)), (5100, s2c(2, AC)), (9000, c2s(2, AC))]
        self.assertEqual(self.diff(a, [a[0], (5101, a[1][1]), a[2]]), 1)


class Fields(Base):
    def test_flags_first_and_union(self):
        """yaftab.c:2622: later flags go to the union, the first ones do not"""
        got = self.recs([(0, c2s(1, SY)), (1, c2s(2, AC)),
                         (2, c2s(2, AC | PU | CWR))])[0]
        self.assertEqual((got.iflags, got.uflags), (SY, AC | PU | CWR))
        plain = [(0, c2s(1, SY)), (1, c2s(2, AC | PU)), (2, c2s(9, AC | PU))]
        push = [plain[0], plain[1], (2, c2s(9, AC | PU))]
        self.assertEqual(self.diff(plain, push), 0)
        cwr = [(0, c2s(1, SY | CWR))] + plain[1:]
        self.assertEqual(self.diff(plain, cwr), 1)

    def test_low_sequence_replaces_the_first_flags(self):
        """yaftab.c:2626: seq <= isn moves the old first flags to the union"""
        got = self.recs([(0, c2s(5, SY)), (1, c2s(5, AC))])[0]
        self.assertEqual((got.isn, got.iflags, got.uflags), (5, AC, SY))
        got = self.recs([(0, c2s(5, AC)), (1, c2s(3, PU)), (2, c2s(6, F))])[0]
        self.assertEqual((got.isn, got.iflags, got.uflags), (3, PU, AC | F))

    def test_tos_first_forward_last_reverse(self):
        """yaftab.c:2126 and 2075"""
        got = self.recs([(0, c2s(1, SY, tos=1)), (1, s2c(1, AC, tos=2)),
                         (2, c2s(2, AC, tos=3)), (3, s2c(2, AC, tos=4))])[0]
        self.assertEqual((got.tos, got.rtos), (1, 4))

    def test_reverse_tos_leaks_into_the_timed_out_record(self):
        """yaftab.c:2075 runs before the timeout test at 3111"""
        got = self.recs([(0, c2s(1, SY)), (1, s2c(1, AC, tos=2)),
                         (61 * S, s2c(2, AC, tos=9))])
        self.assertEqual((got[0].rtos, got[0].rpkt), (9, 1))
        self.assertEqual((got[1].tos, got[1].rpkt), (9, 0))

    def test_ttl_window_id_do_not_show(self):
        plain = [(0, c2s(1, SY)), (1, c2s(2, AC))]
        for change in ({"ttl": 63}, {"ipid": 7}):
            self.assertEqual(
                self.diff(plain, [plain[0], (1, c2s(2, AC, **change))]), 0)
        other = eth(ip4(A, B, 6, tcp(1111, 80, 2, AC, win=7)))
        self.assertEqual(self.diff(plain, [plain[0], (1, other)]), 0)

    def test_same_size_attribute(self):
        """yaftab.c:3179: the keep-alive exception included"""
        def attr(*sizes):
            seq, out = 2, [(0, c2s(1, SY))]
            for i, size in enumerate(sizes):
                out.append((i + 1, c2s(seq, AC, b"x" * size)))
                seq += size
            return self.recs(out)[0].attr
        self.assertEqual(attr(5), 0)
        self.assertEqual(attr(5, 5), 1)
        self.assertEqual(attr(5, 0, 5), 1)
        self.assertEqual(attr(5, 5, 6), 0)
        self.assertEqual(attr(5, 6, 5, 5), 0)
        alive = [(0, c2s(1, SY)), (1, c2s(2, AC, b"xxxxx")),
                 (2, c2s(7, AC, b"xxxxx")), (3, c2s(6, AC, b"x"))]
        self.assertEqual(self.recs(alive)[0].attr, 1)

    def test_udp_same_size_uses_ip_length(self):
        got = self.recs([(0, udp()), (1, udp())], proto=17)[0]
        self.assertEqual((got.attr, got.oct), (1, 56))

    def test_mptcp_record(self):
        """decode.c:1096, yaftab.c:2667, yafcore.c:2754"""
        join = bytes([30, 12, 0x10, 4]) + struct.pack(">II", 77, 0)
        syn = eth(ip4(A, B, 6, tcp(1111, 80, 1, SY, opts=join)))
        got = self.recs([(0, syn), (1, c2s(2, AC))])[0]
        self.assertEqual(got.mptcp, (0, 77, 0, 4, 2))
        self.assertEqual(got.attr, 4)

    def test_icmp_reply_is_its_own_flow(self):
        """yaftab.c:754: type and code are not swapped"""
        ask = eth(ip4(A, B, 1, bytes([8, 0]) + bytes(6)))
        reply = eth(ip4(B, A, 1, bytes(8)))
        self.assertEqual(len(self.recs([(0, ask), (1, reply)], proto=1)), 2)
        self.assertEqual(self.recs([(0, ask)], proto=1)[0].key[3], 2048)

    def test_ipv6_class_is_read_from_the_flow_label(self):
        """decode.c:257 without ntohl()"""
        def cap(vcf):
            return [(0, eth(ip6(A * 4, B * 4, 6, tcp(1, 2, 1, SY), vcf),
                            0x86DD))]
        self.assertEqual(self.recs(cap(0x62000000))[0].tos, 0)
        self.assertEqual(self.recs(cap(0x60005600))[0].tos, 5)


class Fragments(Base):
    def pieces(self, ids=(5, 5), first=24, tos=0):
        body = tcp(1111, 80, 2, AC, b"x" * 40)
        return [(1000, eth(ip4(A, B, 6, body[:first], ipid=ids[0], tos=tos,
                               off=0x2000))),
                (2000, eth(ip4(A, B, 6, body[first:], ipid=ids[1],
                               off=first // 8)))]

    def test_reassembled_packet(self):
        """yafrag.c:391: one packet, time of the last piece"""
        got = self.recs([(0, c2s(1, SY))] + self.pieces())[0]
        self.assertEqual((got.pkt, got.oct, got.attr, got.end),
                         (2, 120, 8, 2))
        got = self.recs([(0, c2s(1, SY))] + self.pieces()[::-1])[0]
        self.assertEqual(got.pkt, 1)    # the first piece is now out of order

    def test_id_of_one_piece_loses_the_packet(self):
        plain = [(0, c2s(1, SY))] + self.pieces()
        self.assertEqual(
            self.diff(plain, [plain[0]] + self.pieces(ids=(4, 5))), 1)
        self.assertEqual(
            self.diff(plain, [plain[0]] + self.pieces(ids=(4, 4))), 0)

    def test_short_first_piece(self):
        """yafrag.c:420 with the double copy of yafrag.c:239 and 284: the
        TCP header is read from the stored first 134 bytes."""
        got = self.recs([(0, c2s(1, SY))] + self.pieces(first=8))
        self.assertEqual([(r.pkt, r.uflags) for r in got], [(2, AC)])

    def test_ipv6_fragments_never_complete(self):
        """decode.c:1046"""
        frag = struct.pack(">BBHI", 6, 0, 0, 9) + tcp(1, 2, 1, SY)
        packet = eth(ip6(A * 4, B * 4, 44, frag), 0x86DD)
        self.assertEqual(self.recs([(0, packet)]), [])


class Decoding(Base):
    def test_ignored_packets(self):
        good = c2s(1, SY)
        self.assertEqual(len(self.recs([(0, good)])), 1)
        for bad in (eth(bytes(28), 0x0806), good[:46], good[:20], good[:10],
                    good[:53], eth(ip6(A * 4, B * 4, 59, b""), 0x86DD)):
            self.assertEqual(sum(self.run_yaf([(0, bad)]).values()), 0)

    def test_cut_payload_still_counts_in_full(self):
        """decode.c:926: the octets come from the IP length"""
        packet = c2s(1, SY, b"x" * 100)[:60]
        self.assertEqual(self.recs([(0, packet)])[0].oct, 140)

    def test_zero_ip_length(self):
        """decode.c:930, 964: the unsigned length wraps, so it is decoded"""
        got = self.recs([(0, c2s(1, SY, total=0))])[0]
        self.assertEqual((got.pkt, got.oct), (1, 0))

    def test_vlan_and_cooked_link_layer(self):
        body = ip4(A, B, 6, tcp(1111, 80, 1, SY))
        tag = eth(struct.pack(">HH", 0xE007, 0x0800) + body, 0x8100)
        got = self.recs([(0, tag), (1, c2s(2, AC))])
        self.assertEqual(sorted((r.vlan, r.pkt) for r in got),
                         [(0, 1), (7, 1)])
        sll = bytes(14) + b"\x08\x00" + body
        self.assertEqual(len(self.recs([(0, sll)], link=113)), 1)

    def test_file_that_ends_inside_a_packet(self):
        """yafcap.c:1212, yaflush.c:221: open flows are lost"""
        got = self.run_yaf([(0, c2s(1, SY))], tail=bytes(9))
        self.assertEqual(sum(got.values()), 0)


class CommandLine(Base):
    def test_whole_program(self):
        plain, dscp, late = [], [], []
        for n in range(3):
            base = n * 10 * S
            for i in range(5):
                flags = SY if i == 0 else AC
                when = base + i * 2000
                plain.append((when, c2s(i + 1, flags, sp=1000 + n)))
                dscp.append((when, c2s(i + 1, flags, sp=1000 + n, tos=0x20)))
                late.append((when + (1000 if i == 4 else 0), plain[-1][1]))
        folder = self.dir.name
        for name, packets in (("plain", plain), ("dscp@all", dscp),
                              ("delay 1 ms@last", late), ("ttl@1", plain)):
            with open(os.path.join(folder, name + ".pcap"), "wb") as handle:
                handle.write(pcap(packets))
        edited = {"dscp@all": 3, "delay 1 ms@last": 3, "ttl@1": 3}
        with open(os.path.join(folder, "edits.json"), "w") as handle:
            json.dump({"flows": 3, "edited": edited}, handle)
        out = os.path.join(folder, "out.json")
        subprocess.run([sys.executable, "-I", "-B",
                        os.path.join(HERE, "predict2.py"), folder, out],
                       check=True)
        with open(out) as handle:
            self.assertEqual(json.load(handle), {
                "flows": 3, "rows": 3,
                "cells": {"dscp@all": [3, 3, None],
                          "delay 1 ms@last": [3, 3, None],
                          "ttl@1": [0, 3, None]}})


if __name__ == "__main__":
    unittest.main()
