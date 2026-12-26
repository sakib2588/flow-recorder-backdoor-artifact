"""The reading rules of YAF 2.19.3 as a script, written from its source (src/yaftab.c, decode.c, yafcore.c) before YAF read any capture.
rows(PCAP) gives the records YAF should export for a classic capture. Settings: idle 60 s, active 120 s, everything else YAF's default.
Not modeled, said in advance: fragments, GRE, multipath TCP, IPv6 packets with extension headers (they move the clock only)."""
import collections, mmap, struct
IDLE, ACTIVE = 60 * 10**9, 120 * 10**9
FIN, SYN, RST, ACK = 1, 2, 4, 16
FF, RF, FFA, RFA = 1, 2, 4, 8

class Side:
    __slots__ = "ifl ufl isn lsn pkt oct same first app".split()
    def __init__(s): s.ifl = s.ufl = s.isn = s.lsn = s.pkt = s.oct = s.same = s.first = s.app = 0

class Flow:
    __slots__ = "key tos rtos st et rd f r state".split()
    def __init__(s, key, tos, t): s.key, s.tos, s.rtos, s.st, s.et, s.rd, s.f, s.r, s.state = key, tos, 0, t, t, 0, Side(), Side(), 0

def frames(m):
    e, unit = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000), b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}[bytes(m[:4])]
    link = struct.unpack(e + "I", m[20:24])[0] & 0xFFFF; assert link in (1, 113), link; rec = struct.Struct(e + "IIII"); pos, end = 24, len(m)
    while pos + 16 <= end:
        s, fr, cap, _ = rec.unpack_from(m, pos); d = pos + 16; pos = d + cap
        if pos > end: return
        yield s * 10**9 + fr * unit, d, pos, 14 if link == 1 else 16

def decode(m, d, end, l2):
    """key, tos, ip length, data length, sequence number, flags. None: YAF skips the packet. (None, 6): clock only."""
    i = d + l2; vlan = 0
    if i > end: return None
    kind = m[i - 2:i]
    while kind in (b"\x81\x00", b"\x88\xa8") and i + 4 <= end: vlan = (m[i] << 8 | m[i + 1]) & 0xFFF; i += 4; kind = m[i - 2:i]
    if kind == b"\x08\x00":
        if i + 20 > end: return None
        h = (m[i] & 15) * 4; n = m[i + 2] << 8 | m[i + 3]; tos = m[i + 1]; pr = m[i + 9]
        if i + h > end or (m[i + 6] << 8 | m[i + 7]) & 0x3FFF: return None
        a, b = m[i + 12:i + 16], m[i + 16:i + 20]
    elif kind == b"\x86\xdd":
        if i + 40 > end: return None
        h = 40; n = (m[i + 4] << 8 | m[i + 5]) + 40; tos = (m[i] << 4 | m[i + 1] >> 4) & 255; pr = m[i + 6]; a, b = m[i + 8:i + 24], m[i + 24:i + 40]
        if pr not in (6, 17, 58): return None, 6
    else: return None
    j = i + h; left = min(end - i, n) - h; sq = fl = sp = dp = 0; l4 = 0
    if pr == 6:
        if left < 13 or left < (m[j + 12] >> 4) * 4: return None
        l4 = (m[j + 12] >> 4) * 4; sp, dp = m[j] << 8 | m[j + 1], m[j + 2] << 8 | m[j + 3]; sq = struct.unpack_from("!I", m, j + 4)[0]; fl = m[j + 13]
    elif pr == 17:
        if left < 8: return None
        l4 = 8; sp, dp = m[j] << 8 | m[j + 1], m[j + 2] << 8 | m[j + 3]
    elif pr in (1, 58):
        if left < 8: return None
        l4 = 8; dp = m[j] << 8 | m[j + 1]
    return (bytes(a), bytes(b), sp, dp, pr, vlan), tos, n, n - h - l4, sq, fl

def tcp(fl, v, sq, flags):
    """Initial flags hold the packet with the lowest sequence number so far, union flags all the others."""
    if v.pkt and sq > v.isn: v.ufl |= flags
    else:
        if v.pkt: v.ufl |= v.ifl
        v.ifl, v.isn = flags, sq
    v.lsn = sq
    if v is fl.f:
        if flags & FIN: fl.state |= FF
        if fl.state & RF and flags & ACK: fl.state |= FFA
    else:
        if flags & FIN: fl.state |= RF
        if fl.state & FF and flags & ACK: fl.state |= RFA
    if flags & RST: fl.state |= 16

def size(v, n, sq, is_tcp):
    """The attribute "all packets with data have the same size"."""
    if is_tcp:
        if not n: return
        keep = v.lsn == sq + 1
        if v.same and n != v.first:
            if not keep: v.same = 0
        elif v.app == 2: pass
        elif v.app == 0: v.app, v.first = 1, n
        elif n == v.first: v.app, v.same = 2, 1
        elif not keep: v.same, v.app = 0, 2
    else:
        if v.same and n != v.first: v.same = 0
        elif v.pkt >= 2: pass
        elif v.pkt == 0: v.first = n
        elif n == v.first: v.same = 1

def row(f, why):
    a, b, sp, dp, pr, vlan = f.key; r = f.r
    x = (f.st // 10**6, f.et // 10**6, a, b, sp, dp, pr, vlan, why, f.f.same, f.f.oct, f.f.pkt, f.tos) + ((f.f.isn, f.f.ifl, f.f.ufl) if pr == 6 else ())
    return x + ((f.rd // 10**6, r.same, r.oct, r.pkt, f.rtos) + ((r.isn, r.ifl, r.ufl) if pr == 6 else ()) if r.pkt else ())

def rows(path):
    out, live, clock, skipped = collections.Counter(), {}, 0, 0
    with open(path, "rb") as h, mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for t, d, end, l2 in frames(m):
            p = decode(m, d, end, l2)
            if p is None: continue
            if t < clock: skipped += 1; continue                    # YAF ignores a packet that is older than one it has read
            before, clock = clock, t
            if p[0] is None: continue
            key, tos, n, data, sq, flags = p; f = live.get(key); rev = False
            if f is None:
                f = live.get((key[1], key[0], key[3], key[2], key[4], key[5])); rev = f is not None
                if rev and before - f.et <= IDLE: f.rtos = tos       # set before the time limits are checked, unless the flow was flushed already
            if f is not None and (t - f.st > ACTIVE or t - f.et > IDLE):
                out[row(f, "active" if t - f.st > ACTIVE and before - f.et <= IDLE else "idle")] += 1; del live[f.key]; f = None
            if f is None: f = live[key] = Flow(key, tos, t); rev = False
            v = f.r if rev else f.f
            if rev and v.pkt == 0: f.rd = t - f.st
            size(v, data if key[4] == 6 else n, sq, key[4] == 6)
            if key[4] == 6: tcp(f, v, sq, flags)
            v.oct += n; v.pkt += 1; f.et = t
            if f.state & 16 or f.state & 15 == 15: out[row(f, "closed")] += 1; del live[f.key]
        for f in live.values(): out[row(f, "idle" if clock - f.et > IDLE else "eof")] += 1
    return out, skipped
