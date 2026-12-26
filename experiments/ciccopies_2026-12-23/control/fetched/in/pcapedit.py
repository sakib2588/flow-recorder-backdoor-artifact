"""Our own packet editor and flow counter for capture files. Standard library only, no code from any other project.

Published rule (arXiv 1909.07866, Section 3.3): the first packet of a flow gets its TTL raised by 1 if it is below 128,
otherwise lowered by 1 (the paper does not say what happens at exactly 128; here it is lowered).
Only the TTL byte and the IP header checksum change. TCP and UDP checksums do not cover the TTL.
"""
import mmap, os, shutil, socket, struct
from collections import namedtuple

Packet = namedtuple("Packet", "t ip ttl proto src dst sport dport flags win size")
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
SYN, FIN, RST, ACK = 2, 1, 4, 16


class Flow:
    __slots__ = "src dst sport dport proto t0 t1 n_out n_in ttl_first ttl_min ttl_max in_ttl_min in_ttl_max win_max ended first_t first_ip".split()

    def __init__(s, p):
        s.src, s.dst, s.sport, s.dport, s.proto, s.t0, s.ttl_first = p.src, p.dst, p.sport, p.dport, p.proto, p.t, p.ttl
        s.n_out = s.n_in = 0; s.ttl_min, s.ttl_max, s.in_ttl_min, s.in_ttl_max, s.win_max, s.ended = 999, 0, 999, 0, 0, False
        s.t1, s.first_t, s.first_ip = p.t, p.t, p.ip

    def add(s, p):
        s.t0, s.t1 = min(s.t0, p.t), max(s.t1, p.t)                             # captures can hold packets out of time order
        if p.src == s.src and p.sport == s.sport:
            if p.t < s.first_t: s.first_t, s.first_ip, s.ttl_first = p.t, p.ip, p.ttl
            s.n_out += 1; s.ttl_min = min(s.ttl_min, p.ttl); s.ttl_max = max(s.ttl_max, p.ttl); s.win_max = max(s.win_max, p.win)
        else:
            s.n_in += 1; s.in_ttl_min = min(s.in_ttl_min, p.ttl); s.in_ttl_max = max(s.in_ttl_max, p.ttl)
        s.ended = s.ended or bool(p.flags & (FIN | RST))


def frames(path):
    """Yields (map, time, offset, captured length, original length, link type) for classic captures and for pcapng."""
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size < 24: raise ValueError(f"too short for a capture: {path}")
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    end = len(m)
    if m[:4] in MAGIC:
        e, unit = MAGIC[m[:4]]; link = struct.unpack(e + "I", m[20:24])[0] & 0xFFFF; rec, pos = struct.Struct(e + "IIII"), 24
        while pos + 16 <= end:
            s, frac, cap, size = rec.unpack_from(m, pos); d = pos + 16; pos = d + cap
            if pos > end: return                                                    # last packet cut off
            yield m, s + frac * unit, d, cap, size, link
        return
    if m[:4] != b"\x0a\x0d\x0d\x0a": raise ValueError(f"not a capture file: {path}")
    pos, e, ifs = 0, "<", []
    while pos + 12 <= end:
        if m[pos:pos + 4] == b"\x0a\x0d\x0d\x0a": e, ifs = ("<" if m[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"), []      # new section
        kind, n = struct.unpack_from(e + "II", m, pos)
        if n < 12 or pos + n > end: return
        if kind == 1:
            link, unit, o = struct.unpack_from(e + "H", m, pos + 8)[0], 10**6, pos + 16
            while o + 4 <= pos + n - 4:
                code, ln = struct.unpack_from(e + "HH", m, o)
                if code == 0: break
                if code == 9: unit = 2 ** (m[o + 4] & 127) if m[o + 4] & 128 else 10 ** m[o + 4]
                o += 4 + ln + (-ln % 4)
            ifs.append((link, unit))
        elif kind == 6:
            k, hi, lo, cap, size = struct.unpack_from(e + "IIIII", m, pos + 8); v = hi << 32 | lo
            if pos + 28 + cap > end: return
            yield m, v // ifs[k][1] + v % ifs[k][1] / ifs[k][1], pos + 28, cap, size, ifs[k][0]
        pos += n


def packets(path):
    """Every IPv4 packet of a capture. Later fragments get protocol -1; protocols other than TCP and UDP keep ports 0."""
    names = {}
    for m, t, d, cap, size, link in frames(path):
        if link not in (1, 113): raise ValueError(f"link type {link} not supported: {path}")
        pos = d + cap; i = d + (14 if link == 1 else 16); kind = m[i - 2:i]
        while kind in (b"\x81\x00", b"\x88\xa8") and i + 4 <= pos: i += 4; kind = m[i - 2:i]
        if kind != b"\x08\x00" or i + 20 > pos: continue
        h = (m[i] & 15) * 4
        if h < 20: continue                                                      # broken header
        proto = m[i + 9]; frag = (m[i + 6] & 31) << 8 | m[i + 7]; j = i + h; sp = dp = fl = w = 0
        if not frag and proto in (6, 17) and j + 4 <= pos:
            sp, dp = m[j] << 8 | m[j + 1], m[j + 2] << 8 | m[j + 3]
            if proto == 6 and j + 16 <= pos: fl, w = m[j + 13], m[j + 14] << 8 | m[j + 15]
        a, b = m[i + 12:i + 16], m[i + 16:i + 20]
        for x in (a, b):
            if x not in names: names[x] = socket.inet_ntoa(x)
        yield Packet(t, i, m[i + 8], -1 if frag else proto, names[a], names[b], sp, dp, fl, w, size)


def keep_incoming(src, dst):
    """UNSW-NB15 was recorded on a router that logged every packet twice: coming in, and going out 5 microseconds later with the TTL one lower.
    Writes a classic capture that holds only what came in. Returns (kept, dropped)."""
    if os.path.exists(dst) and os.path.samefile(src, dst): raise ValueError("the source capture is never overwritten")
    kept = dropped = 0
    with open(dst, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 113))
        for m, t, d, cap, size, link in frames(src):
            if link != 113: raise ValueError(f"only captures with a direction code can be split: {src}")
            if m[d + 1] == 4 and m[d] == 0: dropped += 1; continue
            s = int(t); ns = min(999_999_999, round((t - s) * 1e6) * 1000); kept += 1
            if ns >= 10**9 - 500: s, ns = s + 1, 0
            f.write(struct.pack("<IIII", s, ns, cap, size)); f.write(m[d:d + cap])
    return kept, dropped


def walk(path, idle=60.0):
    """Yields (packet, flow, is_first). A flow ends after an idle gap, or when a plain SYN follows a FIN or RST."""
    live = {}
    for p in packets(path):
        if p.proto == -1: continue
        x, y = (p.src, p.sport), (p.dst, p.dport); k = (p.proto, x, y) if x < y else (p.proto, y, x); f = live.get(k)
        new = f is None or p.t - f.t1 > idle or (f.ended and p.flags & (SYN | ACK) == SYN)
        if new: f = live[k] = Flow(p)
        f.add(p); yield p, f, new


def flows(path, idle=60.0): return [f for _, f, new in walk(path, idle) if new]


def _set_ttl(m, i, new):
    old = m[i + 8] << 8 | m[i + 9]; c = m[i + 10] << 8 | m[i + 11]; m[i + 8] = new
    s = (~c & 0xFFFF) + (~old & 0xFFFF) + (new << 8 | m[i + 9]); s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16)      # RFC 1624
    m[i + 10:i + 12] = struct.pack("!H", ~s & 0xFFFF)


def _copy(src, dst):
    if os.path.exists(dst) and os.path.samefile(src, dst): raise ValueError("the source capture is never overwritten")
    shutil.copyfile(src, dst)


def nudge(ttl): return ttl + 1 if ttl < 128 else ttl - 1


def edit(src, dst, choose, rule=nudge, idle=60.0):
    """Copy src to dst and change the earliest packet the source sent in every flow for which choose(flow) is true.
    The whole flow is known before choose is asked. Returns the number changed."""
    _copy(src, dst); todo = [f for f in flows(src, idle) if choose(f)]
    if todo:
        with open(dst, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
            for f in todo: _set_ttl(m, f.first_ip, rule(f.ttl_first))
    return len(todo)


def shift_ttl(src, dst, by):
    """Path check: every packet's TTL moves by the same amount, as if it passed more routers. It never drops below 1."""
    _copy(src, dst)
    with open(dst, "r+b") as f, mmap.mmap(f.fileno(), 0) as m:
        for p in packets(src): _set_ttl(m, p.ip, min(255, max(min(1, p.ttl), p.ttl + by)))
