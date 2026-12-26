#!/usr/bin/env python3
"""Predict how many YAF 2.19.3 flow records an edit of a capture changes.

Usage: python3 -I -B predict2.py DIR OUT.json

The program re-runs, in Python, the code path of
    yaf --in CAPTURE --out FILE --idle-timeout 60 --active-timeout 120 --no-stats
    ipfixDump --yaf --data --in FILE
as read from the C source (see RULES2.md; the comments below name the C
function each part follows). No constant here was fitted to data.
"""
import json
import mmap
import multiprocessing
import os
import struct
import sys
from collections import Counter, OrderedDict

SEC = 1000000                 # all times are integer microseconds
IDLE = 60 * SEC               # --idle-timeout 60
ACTIVE = 120 * SEC            # --active-timeout 120
FLUSH_DELAY = 5 * SEC         # YF_FLUSH_DELAY
MAX_CQ = 2500                 # YF_MAX_CQ
CAP_COUNT = 64                # YAF_CAP_COUNT
RING = 128                    # slots in the packet ring
FRAG_TIMEOUT = 30 * SEC       # YF_FRAG_TIMEOUT
FRAG_PRUNE = 5 * SEC          # YF_FRAGPRUNE_DELAY
FRAG_MAX = 134                # YF_FRAG_L4H_MAX

END_IDLE, END_ACTIVE, END_CLOSED, END_FORCED = 1, 2, 3, 4
SAME_SIZE, MP_CAPABLE, FRAGMENTS = 0x01, 0x04, 0x08
ST_RST, ST_FFIN, ST_RFIN, ST_FFINACK, ST_RFINACK = 0x01, 0x10, 0x20, 0x40, 0x80
ST_FIN = 0xF0
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10

U32 = 0xFFFFFFFF
HUGE = 1 << 62                # a size_t that wrapped below zero
PAD = bytes(256)              # bytes past the end of a cut packet read as 0
NO_MPTCP = (0, 0, 0, 0, 0)    # idsn, token, mss, addrid, flags

be16 = struct.Struct(">H").unpack_from
be32 = struct.Struct(">I").unpack_from
be64 = struct.Struct(">Q").unpack_from
tcp_head = struct.Struct(">HHIIBB").unpack_from


class PcapError(Exception):
    pass


# ------------------------------------------------------------- layer 2

def decode_l2(dlt, b, cap):
    """yfDecodeL2 and yfDecodeL2Shim. Returns (offset, ethertype, vlan) or None."""
    if dlt == 1:                                  # DLT_EN10MB
        if cap < 14:
            return None
        off, etype = 14, be16(b, 12)[0]
    elif dlt == 113:                              # DLT_LINUX_SLL
        if cap < 16:
            return None
        off, etype = 16, be16(b, 14)[0]
    elif dlt in (12, 14, 101):                    # DLT_RAW
        if cap < 1:
            return None
        etype = {4: 0x0800, 6: 0x86DD}.get(b[0] >> 4)
        return (0, etype, 0) if etype else None
    else:
        raise PcapError("data link type %d is not modeled" % dlt)
    vlan = 0
    while True:
        if etype == 0x8100:
            if cap - off < 4:
                return None
            vlan = be16(b, off)[0] & 0x0FFF
            etype = be16(b, off + 2)[0]
            off += 4
        elif etype in (0x8847, 0x8848):
            if cap - off < 4:
                return None
            entry = be32(b, off)[0]
            off += 4
            if entry & 0x100:
                if cap - off < 1:
                    return None
                etype = {4: 0x0800, 6: 0x86DD}.get(b[off] >> 4)
                if etype is None:
                    return None
        elif etype == 0x8864:
            if cap - off < 8:
                return None
            etype = {0x0021: 0x0800, 0x0057: 0x86DD, 0x0281: 0x8847,
                     0x0283: 0x8848}.get(be16(b, off + 6)[0])
            if etype is None:
                return None
            off += 8
        else:
            return off, etype, vlan


# ------------------------------------------------------------- layer 4

def tcp_options(b, off, op_len, avail):
    """yfDecodeTCPOptions: MSS and MPTCP. off is the first option byte."""
    if avail < op_len:
        return NO_MPTCP
    idsn = token = mss = addrid = flags = 0
    pos = 0
    while pos + 2 < op_len:
        kind = b[off + pos]
        if kind < 2:
            pos += 1
            continue
        length = b[off + pos + 1]
        pos += 2
        if length > op_len or length < 2:
            break
        if kind == 30:
            first = b[off + pos]
            sub = first >> 4
            pos += 1
            at = off + pos
            if sub == 0:
                if b[at] & 0x7:
                    flags = 1
            elif sub == 1:
                if length == 12:
                    token = be32(b, at + 1)[0]
                    if not first & 1:
                        flags |= 0x02
                flags |= 0x01
                addrid = b[at]
            elif sub == 2:
                dss = b[at]
                if dss & 0x04:
                    skip = 8 if dss & 0x02 else 4 if dss & 0x01 else 0
                    if dss & 0x08:
                        idsn = be64(b, at + 1 + skip)[0]
                    else:
                        idsn = be32(b, at + 1 + skip)[0]
            elif sub in (3, 4):
                pass
            elif sub == 5:
                flags |= 0x02
                if length == 4:
                    addrid = b[at]
            elif sub == 6:
                flags |= 0x04
            elif sub == 7:
                flags |= 0x08
            else:
                break
            pos -= 1
        elif kind == 2:
            mss = be16(b, off + pos)[0]
        pos += length - 2
    return (idsn, token, mss, addrid, flags)


# ----------------------------------------------------------- fragments

class FragNode:
    __slots__ = ("last", "first", "final", "l4", "tos", "sp", "dp", "vlan",
                 "tcp", "l2len", "records", "paylen", "payoff", "payload")


class FragTable:
    """yafrag.c with max_payload 0. IPv6 nodes can never complete
    (decode.c:1046 always sets 'more'), so they only move the clock."""

    def __init__(self):
        self.ctime = 0
        self.prunetime = 0
        self.nodes = OrderedDict()

    def prune(self):
        if self.prunetime and not self.ctime > self.prunetime + FRAG_PRUNE:
            return
        self.prunetime = self.ctime
        limit = self.ctime - FRAG_TIMEOUT
        while self.nodes:
            key = next(iter(self.nodes))
            if limit >= 0 and not limit > self.nodes[key].last:
                break
            del self.nodes[key]

    def tick(self, ptime):
        if ptime < self.ctime:
            return False
        self.ctime = ptime
        return True

    def add(self, ptime, key, tos, sp, dp, vlan, off, more, iphlen, l4hlen,
            iplen, l2len, tcp, header_len, b, cap):
        """yfDefragPBuf. Returns the values of the whole packet, or None."""
        if not self.tick(ptime):
            return None
        node = self.nodes.get(key)
        if node is None:
            node = self.nodes[key] = FragNode()
            node.first = node.final = node.l4 = False
            node.tos, node.sp, node.dp, node.vlan = tos, sp, dp, vlan
            node.tcp = (0, 0, NO_MPTCP)
            node.records = []
            node.paylen = node.payoff = 0
            node.payload = bytearray(FRAG_MAX)
        else:
            self.nodes.move_to_end(key)
        node.last = ptime
        proto = key[3]
        if off == 0 and l4hlen:
            node.sp, node.dp = sp, dp
            node.payoff = l4hlen
            if proto == 6:
                node.tcp = tcp
            node.l4 = True
        node.l2len = l2len
        self._store(node, off, more, iphlen, l4hlen, iplen & 0xFFFF, b, cap)
        extra = self._complete(node, key, proto, iphlen)
        done = None
        if extra is not None:
            total = (extra[0] + iphlen) & 0xFFFF
            done = (node, total, header_len + extra[1])
        self.prune()
        return done

    @staticmethod
    def _store(node, off, more, iphlen, l4hlen, iplen, b, cap):
        """yfFragAdd without payload capture."""
        node.records.append((off, (iplen - iphlen) & 0xFFFF))
        pay_offset = iphlen + node.l2len + l4hlen
        if off == 0:
            node.first = True
            start = min(cap, FRAG_MAX)
            node.payload[0:start] = b[0:start]
            node.paylen = start
        else:
            start = off + pay_offset
        if not more:
            node.final = True
        if node.l4 or node.paylen >= FRAG_MAX:
            return
        count = iplen - iphlen - l4hlen
        over = start + count - FRAG_MAX
        if over > 0:
            count -= over
        if count <= 0 or cap < count + pay_offset:
            return
        node.payload[start:start + count] = b[pay_offset:pay_offset + count]
        if start + count > node.paylen:
            node.paylen = start + count

    def _complete(self, node, key, proto, iphlen):
        """yfFragComplete. Returns (end offset, late TCP header length)."""
        if not node.first or not node.final:
            return None
        node.records.sort(key=lambda r: r[0])
        end = 0
        for start, length in node.records:
            if start > end:
                return None
            end = start + length
        late = 0
        if not node.l4 and proto == 6:            # yfDefragTCP
            pkt = bytes(node.payload[iphlen + node.l2len:]) + PAD
            if node.paylen < 13 or node.paylen < (pkt[12] >> 4) * 4:
                del self.nodes[key]
                return None
            sp, dp, seq, _, _, flags = tcp_head(pkt)
            node.sp, node.dp = sp, dp
            node.tcp = (seq, flags, NO_MPTCP)
            late = (pkt[12] >> 4) * 4
        del self.nodes[key]
        return end, late


# ---------------------------------------------------------- flow table

class Side:
    """yfFlowVal_t"""
    __slots__ = ("pkt", "oct", "isn", "lsn", "iflags", "uflags", "attr",
                 "appkt", "size1", "vlan")

    def __init__(self):
        self.pkt = self.oct = self.isn = self.lsn = 0
        self.iflags = self.uflags = self.attr = 0
        self.appkt = self.size1 = self.vlan = 0


class Flow:
    """yfFlowNode_t"""
    __slots__ = ("key", "stime", "etime", "state", "tos", "rtos", "rdtime",
                 "fwd", "rev", "idsn", "token", "mss", "addrid", "mpflags")

    def __init__(self, key, tos, ptime):
        self.key = key
        self.tos = tos
        self.stime = self.etime = ptime
        self.state = self.rtos = self.rdtime = 0
        self.fwd = Side()
        self.rev = Side()
        self.idsn = self.token = self.mss = self.addrid = self.mpflags = 0


def record_of(flow, reason):
    """yfWriteFlow plus the ipfixDump printing: one tuple per record that
    holds every printed field that is not a function of the others.

    Start and end count in milliseconds only: ipfixDump prints the fraction
    of the microsecond fields as zero (ipfixDumpPrint.c, FB_DT_MICROSEC)."""
    f, r = flow.fwd, flow.rev
    rec = (flow.key, flow.stime // 1000, flow.etime // 1000, f.oct, f.pkt,
           f.attr, reason, f.vlan, flow.tos)
    both = r.pkt > 0
    if both:
        rec += (r.oct, r.pkt, r.attr, flow.rdtime, r.vlan, flow.rtos)
    if flow.key[4] == 6:
        rec += ("tcp", f.isn, f.iflags, f.uflags)
        if both:
            rec += (r.isn, r.iflags, r.uflags)
        if flow.token:
            rec += ("mptcp", flow.idsn, flow.token, flow.mss, flow.addrid,
                    flow.mpflags)
    return rec


class FlowTable:
    def __init__(self):
        self.ctime = 0
        self.flushtime = 0
        self.active = OrderedDict()   # table and active queue in one
        self.closed = []              # close queue
        self.written = Counter()

    def close(self, flow, reason):
        del self.active[flow.key]
        self.closed.append(record_of(flow, reason))

    def flush(self, final=False):
        """yfFlowTabFlush"""
        if (not final and self.flushtime
                and not self.ctime > self.flushtime + FLUSH_DELAY
                and len(self.closed) < MAX_CQ):
            return
        self.flushtime = self.ctime
        limit = self.ctime - IDLE     # unsigned in C: below zero wraps high
        active = self.active
        while active:
            flow = next(iter(active.values()))
            if limit >= 0 and not flow.etime < limit:
                break
            self.close(flow, END_IDLE)
        if final:
            while active:
                self.close(next(iter(active.values())), END_FORCED)
        self.written.update(self.closed)
        self.closed = []

    def packet(self, ptime, key, tos, vlan, iplen, datalen, frag, tcp):
        """yfFlowPBuf without --force-read-all"""
        if ptime < self.ctime:
            return                    # out of sequence: dropped
        self.ctime = ptime
        active = self.active
        flow = active.get(key)
        if flow is not None:
            side = flow.fwd
        else:
            sip, dip, sp, dp, proto, tag = key
            if proto == 1 or proto == 58:
                flow = active.get((dip, sip, sp, dp, proto, tag))
            else:
                flow = active.get((dip, sip, dp, sp, proto, tag))
            if flow is not None:
                side = flow.rev
                flow.rtos = tos       # set before the timeout test
        if flow is None:
            flow = active[key] = Flow(key, tos, ptime)
            side = flow.fwd
        else:
            if ptime > flow.stime + ACTIVE:
                reason = END_ACTIVE
            elif ptime > flow.etime + IDLE:
                reason = END_IDLE
            else:
                reason = 0
            if reason:
                self.close(flow, reason)
                flow = active[key] = Flow(key, tos, ptime)
                side = flow.fwd

        if side.pkt == 0:
            side.vlan = vlan
            if side is flow.rev:
                flow.rdtime = ptime - flow.stime

        if tcp is not None:
            seq, flags, mptcp = tcp
            if datalen:
                if side.attr & SAME_SIZE and datalen != side.size1:
                    if side.lsn != (seq + 1) & U32:
                        side.attr &= ~SAME_SIZE
                elif side.appkt == 2:
                    pass
                elif side.appkt == 0:
                    side.appkt = 1
                    side.size1 = datalen & 0xFFFF
                elif datalen == side.size1:
                    side.appkt = 2
                    side.attr |= SAME_SIZE
                elif side.lsn != (seq + 1) & U32:
                    side.attr &= ~SAME_SIZE
                    side.appkt = 2
            self._tcp(flow, side, seq, flags, mptcp)
        else:
            if side.attr & SAME_SIZE and iplen != side.size1:
                side.attr &= ~SAME_SIZE
            elif side.pkt >= 2:
                pass
            elif side.pkt == 0:
                side.size1 = iplen & 0xFFFF
            elif iplen == side.size1:
                side.attr |= SAME_SIZE

        if frag:
            side.attr |= FRAGMENTS
        side.oct += iplen
        side.pkt += 1
        flow.etime = ptime

        state = flow.state
        if state and (state & ST_FIN == ST_FIN or state & ST_RST):
            self.close(flow, END_CLOSED)
        else:
            active.move_to_end(flow.key)

    @staticmethod
    def _tcp(flow, side, seq, flags, mptcp):
        """yfFlowPktTCP"""
        if side.pkt and seq > side.isn:
            side.uflags |= flags
        else:
            if side.pkt:
                side.uflags |= side.iflags
            side.iflags = flags
            side.isn = seq
        side.lsn = seq
        if side is flow.fwd:
            if flags & FIN:
                flow.state |= ST_FFIN
            if flow.state & ST_RFIN and flags & ACK:
                flow.state |= ST_FFINACK
        else:
            if flags & FIN:
                flow.state |= ST_RFIN
            if flow.state & ST_FFIN and flags & ACK:
                flow.state |= ST_RFINACK
        if flags & RST:
            flow.state |= ST_RST
        if mptcp is NO_MPTCP:
            flow.mss = 0
            return
        idsn, token, mss, addrid, mpf = mptcp
        if mpf & 0x01:
            side.attr |= MP_CAPABLE
        if flags & SYN:
            if not flow.token:
                flow.token = token
            if mpf & 0x02:
                flow.mpflags |= 0x02
        elif mpf & 0x02:
            flow.mpflags |= 0x01
        if not flow.idsn:
            flow.idsn = idsn
        flow.mss = mss
        flow.mpflags |= mpf & 0xFC
        if not flow.addrid:
            flow.addrid = addrid


# ---------------------------------------------------------- the capture

def simulate(path):
    """Counter of the flow records that YAF writes for the capture."""
    with open(path, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if size < 24:
            raise PcapError("%s: no pcap header" % path)
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _simulate(data, size, path)


def _simulate(data, size, path):
    magic, _, _, _, _, _, link = struct.unpack("<IHHiIII", data[:24])
    if magic != 0xA1B2C3D4:
        raise PcapError("%s: not a little endian microsecond pcap" % path)
    dlt = link & 0xFFFF
    head = struct.Struct("<IIII").unpack_from
    table = FlowTable()
    frags = FragTable()
    ports = [(0, 0)] * RING       # ports left in each ring slot
    ready = []                    # packets of the current batch
    pos = 24
    count = 0
    cut = False
    while pos < size:
        if pos + 16 > size:
            cut = True
            break
        sec, usec, cap, _ = head(data, pos)
        pos += 16
        if pos + cap > size:
            cut = True
            break
        item = decode(dlt, data[pos:pos + cap] + PAD, cap,
                      sec * SEC + usec, frags, ports, count % RING)
        pos += cap
        count += 1
        if item is not None:
            ready.append(item)
        if count % CAP_COUNT == 0:
            for item in ready:
                table.packet(*item)
            ready = []
            table.flush()
    if cut:
        # pcap_dispatch() reports an error: the batch being read and the
        # open flows are never written (yafcap.c:1203-1212, yaflush.c:221).
        sys.stderr.write("warning: %s ends inside a packet\n" % path)
        return table.written
    for item in ready:
        table.packet(*item)
    table.flush()
    table.flush(final=True)
    return table.written


def decode(dlt, b, cap, ptime, frags, ports, slot):
    """yfDecodeToPBuf and yfDefragPBuf. Returns the arguments of
    FlowTable.packet, or None if YAF skips the packet."""
    layer2 = decode_l2(dlt, b, cap)
    if layer2 is None:
        return None
    p, etype, vlan = layer2
    l2len = p
    rem = cap - p
    fragment = False
    if etype == 0x0800:                           # yfDecodeIPv4
        if rem < 1:
            return None
        iphlen = (b[p] & 0x0F) * 4
        if rem < iphlen:
            return None
        iplen, ipid, offset = struct.unpack_from(">HHH", b, p + 2)
        rem = min(rem, iplen) - iphlen
        if rem < 0:
            rem = HUGE
        tos = b[p + 1]
        proto = b[p + 9]
        sip = b[p + 12:p + 16]
        dip = b[p + 16:p + 20]
        if offset & 0x3FFF:
            fragment = True
            more = bool(offset & 0x2000)
            offset = (offset & 0x1FFF) * 8
        p += iphlen
    elif etype == 0x86DD:                         # yfDecodeIPv6
        if rem < 40:
            return None
        iplen = be16(b, p + 4)[0] + 40
        rem = min(rem, iplen)
        # YF_VCF6_CLASS is applied without ntohl(): on a little endian
        # machine it yields flow label bits, not the traffic class.
        tos = (b[p + 2] >> 4) | (b[p + 3] & 0x0F) << 4
        nxt = b[p + 6]
        sip = b[p + 8:p + 24]
        dip = b[p + 24:p + 40]
        step = 40
        while True:
            rem -= step
            p += step
            if nxt == 59:
                return None
            if nxt == 44:
                step = 8
                if rem < 8:
                    return None
                nxt = b[p]
                offset = be16(b, p + 2)[0] & 0xFFF8
                fragment = True
            elif nxt in (0, 43, 60):
                if rem < 2:
                    return None
                nxt = b[p]
                step = b[p + 1] * 8 + 8
                if rem < step:
                    return None
            else:
                break
        proto = nxt
    else:
        return None

    # layer 4, skipped for all fragments but the first
    tcp = None
    l4hlen = 0
    if fragment and offset:
        sp, dp = ports[slot]
    elif proto == 6:                              # yfDecodeTCP
        hlen = (b[p + 12] >> 4) * 4
        if rem < 13 or rem < hlen:
            if not fragment:
                return None
            sp, dp = ports[slot]
        else:
            sp, dp, seq, _, _, flags = tcp_head(b, p)
            mptcp = NO_MPTCP
            if hlen > 20:
                opts = b[p + 20:p + hlen]
                if 30 in opts or 2 in opts:
                    mptcp = tcp_options(b, p + 20, hlen - 20, rem - 20)
            tcp = (seq, flags, mptcp)
            l4hlen = hlen
            p += hlen
    elif proto == 17:
        if rem < 8:
            return None
        sp, dp = struct.unpack_from(">HH", b, p)
        l4hlen = 8
        p += 8
    elif proto == 1 or proto == 58:
        if rem < 8:
            return None
        sp = 0
        dp = b[p] << 8 | b[p + 1]
        l4hlen = 8
        p += 8
    else:
        sp = dp = 0
    ports[slot] = (sp, dp)

    if fragment:
        if etype != 0x0800:
            if frags.tick(ptime):
                frags.prune()
            return None
        whole = frags.add(ptime, (ipid, sip, dip, proto), tos, sp, dp, vlan,
                          offset, more, iphlen, l4hlen, iplen, l2len, tcp,
                          p, b, cap)
        if whole is None:
            return None
        node, iplen, p = whole
        tos, vlan, sp, dp = node.tos, node.vlan, node.sp, node.dp
        ports[slot] = (sp, dp)
        tcp = node.tcp if proto == 6 else None
    if ptime == 0:
        return None
    datalen = (iplen - p + l2len) & U32
    return (ptime, (sip, dip, sp, dp, proto, vlan), tos, vlan, iplen, datalen,
            fragment, tcp)


# --------------------------------------------------------- command line

PLAIN = None


def changed(path):
    """Size of the multiset difference: records of path minus plain."""
    return sum((simulate(path) - PLAIN).values())


def main(argv):
    global PLAIN
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    folder, out = argv[1], argv[2]
    with open(os.path.join(folder, "edits.json")) as handle:
        edits = json.load(handle)
    names = []
    for name in edits["edited"]:
        if os.path.exists(os.path.join(folder, name + ".pcap")):
            names.append(name)
        else:
            sys.stderr.write("warning: no capture for edit %s\n" % name)
    PLAIN = simulate(os.path.join(folder, "plain.pcap"))
    paths = [os.path.join(folder, name + ".pcap") for name in names]
    counts = [None] * len(paths)
    if len(paths) > 1:
        # This process and one child share the work: two processes in all.
        with multiprocessing.get_context("fork").Pool(1) as pool:
            other = pool.map_async(changed, paths[1::2], chunksize=1)
            counts[0::2] = [changed(path) for path in paths[0::2]]
            counts[1::2] = other.get()
    elif paths:
        counts[0] = changed(paths[0])
    result = {
        "flows": edits["flows"],
        "rows": sum(PLAIN.values()),
        "cells": {name: [count, edits["edited"][name], None]
                  for name, count in zip(names, counts)},
    }
    with open(out, "w") as handle:
        json.dump(result, handle, indent=1)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
