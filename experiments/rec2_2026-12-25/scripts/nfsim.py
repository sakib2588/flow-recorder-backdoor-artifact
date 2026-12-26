"""The reading rules of nfpcapd from nfdump 1.8.1 as a script, from its source (src/nfpcapd: pcaproc.c, decode_ip.c, decode_transport.c, flowhash.c, flowdump.c, packet_pcap_file.c), before nfpcapd read any capture.
rows(PCAP) gives the TCP records over IPv4. Settings: -e 120,60 and the option fat, everything else default. One record per direction.
Not modeled, said in advance: fragments, tunnels, IPv6, other protocols (they move the clock only)."""
import collections, mmap; from common import frames, tcp4
ACTIVE, IDLE, STEP, WIN = 120, 60, 5, 300; SIZE = max(ACTIVE, IDLE) + 1; U64 = (1 << 64) - 1
class Node:
    __slots__ = "key st et pk oct fl lo hi rev c s a flag slot".split()
    def __init__(n, key, t, ln, fl, ttl): n.key, n.st, n.et, n.pk, n.oct, n.fl, n.lo, n.hi, n.rev, n.c, n.s, n.a, n.flag, n.slot = key, t, t, 1, ln, fl, ttl, ttl, None, 0, 0, 0, 0, None
def rows(path):
    out, live, wheel = collections.Counter(), {}, [{} for _ in range(SIZE)]; last_run = tick = maint = 0; valid = False; start = None
    def due(n): return min(n.et // 10**6 + IDLE, n.st // 10**6 + ACTIVE)
    def put(n, now):
        if n.slot is not None: wheel[n.slot].pop(n.key, None)
        n.slot = max(due(n), now) % SIZE; wheel[n.slot][n.key] = n
    def write(n): out[n.key + (n.st // 1000, n.et // 1000, n.pk, n.oct, n.fl, n.lo, n.hi) + ((n.c, n.s, n.a) if n.a else ())] += 1    # the three latencies are written only when the application latency is not 0
    def remove(n):
        if n.rev: n.rev.rev = None; n.rev = None
        del live[n.key]; wheel[n.slot].pop(n.key, None) if n.slot is not None else None
    def check(when):
        nonlocal tick, maint, valid
        if not valid: tick = maint = when; valid = True; return
        if when < tick or when - maint < STEP: return
        slots = range(SIZE) if when - tick >= SIZE else [k % SIZE for k in range(tick + 1, when + 1)]; got = [wheel[k] for k in slots]
        for k in slots: wheel[k] = {}
        for g in got:
            for n in g.values():
                n.slot = None
                if when >= due(n): remove(n); write(n)
                else: put(n, when)
        tick = maint = when
    with open(path, "rb") as h, mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for t, i, end in frames(m):
            sec = t // 10**6
            if start is None: start = sec - sec % WIN
            if sec - start >= WIN: start = sec - sec % WIN; check(start)
            p = tcp4(m, i, end)
            if p:
                a, b, sp, dp, _, _, _, fl, _, ttl, _, ln, _, _ = p; key = (a, b, sp, dp); n = live.get(key); flush = fl & 5
                if n is None:
                    n = Node(key, t, ln, fl, ttl)
                    if flush: write(n)                                                 # a FIN or RST ends the record at once
                    else:
                        live[key] = n; put(n, 0); r = live.get((b, a, dp, sp))
                        if r: n.rev, r.rev = r, n; n.s = r.s = (t - r.st) & U64; n.flag, r.flag = 2, 1
                else:
                    n.fl |= fl; n.pk += 1; n.oct += ln; n.et = t; r = n.rev
                    if n.flag == 1:
                        if r: n.c = r.c = (t - r.et) & U64; n.flag = 0
                    elif n.flag == 2:
                        if r: n.a = r.a = (t - r.et) & U64; n.flag = r.flag = 0
                    n.lo, n.hi = min(n.lo, ttl), max(n.hi, ttl)
                    if flush: remove(n); write(n)
                    else: put(n, sec)
            if sec - last_run > 1: check(sec); last_run = sec
        for n in live.values(): write(n)
    return out
