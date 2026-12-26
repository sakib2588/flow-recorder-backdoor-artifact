"""The reading rules of Tstat (repository of December 25, 2026, md5 of the archive in FROZEN.md5) as a script, from its source (tstat/tcp.c, rexmit.c, output.c, tstat.c), before Tstat read any capture.
rows(PCAP) gives the lines of log_tcp_complete and log_tcp_nocomplete, with the columns that one of the 21 edits can change plus addresses, ports, packets and times. All settings default (every column, idle limit 300 s).
Not modeled, said in advance: IPv6, fragments, tunnels, the TLS and HTTP columns, the exact moment of the idle cleaning (a flow counts as cleaned after 305 s of silence, a lone SYN after 15 s)."""
import collections, math, mmap; from common import frames, tcp4
M = 0xFFFFFFFF; DUP, NOSAMPLE, BATCH = 4, 32, 16
class Seg:
    __slots__ = "a b retrans acked time id kind".split()
    def __init__(s, a, ln, t, i): s.a, s.b, s.retrans, s.acked, s.time, s.id, s.kind = a, (a + ln - 1) & M, 0, 0, t, i, 0
class Quad:
    __slots__ = "segs next prev".split()
    def __init__(q): q.segs, q.next, q.prev = [], None, None
class Side:
    __slots__ = "syn rst fin finseq isn closed ws has_ws lo hi pk wmax wmin wzero wcur seq mlast mcount msizes push rmin rmax rsum rsum2 rcount cls quads d0 d1 a0 its its_sum its_sum2 dn dt bad".split()
    def __init__(s):
        for k in s.__slots__: setattr(s, k, 0)
        s.closed = s.has_ws = False; s.msizes, s.its = [], []; s.cls, s.quads = [0] * 8, [None] * 4
def avg(x, n): return x / (n + .0001)
def dev(x, x2, n):
    if n <= 2: return 0.0
    v = (x2 - x * x / n) / (n - 1); return math.sqrt(v) if v >= 0 else math.nan
def gap(a, b): return b - a if b > a else 0
def quad(s, seq):
    k = seq >> 30; q = s.quads[k]
    if q and q.next and q.prev: return q
    n, o, p = (k + 1) % 4, (k + 2) % 4, (k + 3) % 4
    for x in (k, n, p):
        if s.quads[x] is None: s.quads[x] = Quad()
    s.quads[o] = None; q = s.quads; q[k].prev, q[k].next, q[n].prev, q[p].next, q[n].next, q[p].prev = q[p], q[n], q[k], q[k], None, None
    return q[k]
def classify(v, o, seg, before, ln, ip_id, seen, rec, now):
    """real_rules_test: what kind of repeat is this? `before` is the segment ahead of it in the list."""
    mean = avg(v.rsum, v.rcount) + avg(o.rsum, o.rcount); rto = mean + 4 * dev(v.rsum + o.rsum, v.rsum2 + o.rsum2, v.rcount + o.rcount); rtt = v.rmin + o.rmin; valid = v.rcount != 0 and o.rcount != 0
    if rto < 100000: rto = 100000
    if rtt < 1000: rtt = 1000
    if not seen: rec = now - before.time if before else -1.0
    prev = before.kind if before else 0
    if not valid:
        rtt, rto = 5000, 500000
        if rec == -1.0: rec = now - seg.time
    other, late, quick = seg.id != ip_id, rec > rto, rec < mean; three = before is not None and before.acked > 3 and rec < rto; near = now - seg.time < rtt
    c = lambda x: x if valid else x | NOSAMPLE
    if ln == 1 and o.wcur == 0 and v.syn and o.syn: return 5
    if quick and prev != 0: return prev | BATCH
    if not seg.acked:
        if seen:
            if not other: return c(DUP)
            if late or three: return c(2 if three else 1)
            return c(8) if quick else c(9) if not late else c(15)
        if late or three: return c(2 if three else 1)
        if near: return c(3)
        return c(10) if quick else c(11) if not late else c(15)
    if not other: return c(DUP)
    if late or three: return c(7 if three else 6)
    return c(12) if quick else c(13) if not late else c(15)
def count(v, kind):
    k = kind & 15
    if k: v.cls[k if k <= 7 else 0] += 1                                                # cls[0] is the column "unknown"
def addseg(v, o, q, a, ln, ip_id, now):
    b = (a + ln - 1) & M; g = q.segs; rex = 0; split = False; k = len(g) if g and a > g[-1].b else 0
    while k < len(g):
        s = g[k]
        if a > s.b: k += 1; continue
        if a < s.a:
            new = Seg(a, ln, now, ip_id); before = g[k - 1] if k else None; g.insert(k, new); k += 1
            if b <= s.a: new.kind = classify(v, o, s, before, ln, ip_id, False, 0, now); count(v, new.kind); return rex
            new.b = (s.a - 1) & M; new.kind = classify(v, o, s, before, (new.b - new.a) & M, ip_id, False, 0, now); count(v, new.kind); a = s.a; ln = b - a + 1
        s.retrans = (s.retrans + 1) & 255; rec = now - s.time
        if not split: s.time = now
        before = g[k - 1] if k else None
        if b <= s.b: rex += ln; s.kind = classify(v, o, s, before, ln, ip_id, True, rec, now); count(v, s.kind); return rex
        split = True; rex += s.b - a + 1; a = (s.b + 1) & M; s.kind = classify(v, o, s, before, rex, ip_id, True, rec, now); count(v, s.kind); ln = b - a + 1; k += 1
    g.append(Seg(a, ln, now, ip_id))
    if len(g) > 100: f = g.pop(0); g[0].a = f.a
    return rex
def resent(v, o, a, ln, ip_id, now):
    b = (a + ln - 1) & M; q = quad(v, a)
    if a >> 30 == b >> 30: return addseg(v, o, q, a, ln, ip_id, now)
    n1 = ((a >> 30) + 1 << 30) - a; r = addseg(v, o, q, a, n1, ip_id, now); return r + addseg(v, o, q.next, (b >> 30) << 30, ln - n1, ip_id, now)
def collapse(q):
    g = q.segs; k = 0
    while k + 1 < len(g) and g[k].acked:
        s, n = g[k], g[k + 1]
        if n.acked and (s.b + 1) & M == n.a:
            s.b, s.acked = n.b, n.acked
            if n.time > s.time: s.time, s.id, s.kind = n.time, n.id, n.kind
            del g[k + 1]
        else: k += 1
def acked(v, ack, now):
    q = quad(v, ack); ch = False; last = 0
    for s in q.prev.segs:
        if not s.acked: s.acked = 1; ch = True; last = max(last, s.time)
    if ch: collapse(q.prev)
    ch = False
    for s in q.segs:
        if ack <= s.a: break
        last = max(last, s.time); s.acked += 1
        if s.acked > 1: continue
        ch = True
        if ack == (s.b + 1) & M and not last > s.time and s.retrans == 0:
            e = gap(s.time, now); v.rmin = e if v.rmin == 0 or v.rmin > e else v.rmin; v.rmax = max(v.rmax, e); v.rsum += e; v.rsum2 += e * e; v.rcount += 1
    if ch: collapse(q)
def scale(m, j, hl, end):
    k, e = j + 20, min(j + hl, end)
    r = -1
    while k < e:
        o = m[k]
        if o < 2: k += 1; continue                                                     # Tstat steps over the end mark too
        if k + 1 >= e or m[k + 1] < 2 or k + m[k + 1] > e: break
        if o == 3: r = m[k + 2]
        k += m[k + 1]
    return r
class Conn:
    __slots__ = "key c s first last pk".split()
    def __init__(f, key, t): f.key, f.c, f.s, f.first, f.last, f.pk = key, Side(), Side(), t, t, 0
def line(f, complete):
    x = f.key + (f.c.pk, f.s.pk, f.first, f.last, complete) + tuple(gap(f.first, v) for s in (f.c, f.s) for v in (s.d0, s.d1, s.a0))
    if not complete: return x                                                           # the nocomplete log has the core columns only
    for s in (f.c, f.s): x += (s.rmin, s.rmax, s.rsum, s.rsum2, s.rcount, s.lo, s.hi, s.ws, s.wmax, s.wmin, s.wzero, s.bad, tuple(s.cls), s.mcount, tuple(s.msizes), s.push, tuple(s.its[:9]), s.its_sum, s.its_sum2)
    return x
def rows(path):
    out, live, now = collections.Counter(), {}, 0
    def both(f): return f.c.syn > 0 and f.s.syn > 0
    def close(f, complete): out[line(f, complete)] += 1; live.pop(f.key, None)
    with open(path, "rb") as h, mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for now, i, end in frames(m):
            p = tcp4(m, i, end)
            if p is None: continue
            a, b, sp, dp, sq, ak, hl, fl, win, ttl, ip_id, ln, ih, j = p; F, S, R, P, A = fl & 1, fl & 2, fl & 4, fl & 8, fl & 16
            f = live.get((a, b, sp, dp)); out_dir = True
            if f is None: f = live.get((b, a, dp, sp)); out_dir = f is None
            if f is not None:
                g = gap(f.last, now); lone = (f.c.syn > 0) != (f.s.syn > 0) and f.pk == f.c.syn + f.s.syn
                if g > 305 * 10**6 or lone and g > 15 * 10**6: close(f, both(f)); f = None; out_dir = True
            if f is None:
                if not S or A: continue                                                 # a connection starts with a SYN only
                f = live[(a, b, sp, dp)] = Conn((a, b, sp, dp), now)
            f.last = now; v, o = (f.c, f.s) if out_dir else (f.s, f.c); n = ln - ih - hl
            if S: v.syn += 1
            if R: v.rst += 1
            if F: v.fin += 1; v.finseq = (sq + n) & M
            if out_dir and not S and o.syn == 0 and n != 0: close(f, both(f)); continue        # "half duplex" rule: this packet is in the times only
            if A and o.fin >= 1 and ak >= (o.finseq + 1) & M: o.closed = True
            w = (win << v.ws if v.has_ws and o.has_ws else win) if A or S else 0
            if S:
                if v.syn > 1 and v.isn != sq: v.bad = 1
                v.isn = sq
            z = scale(m, j, hl, end)
            if z != -1: v.ws, v.has_ws = z, True
            if not S and not (v.has_ws and o.has_ws): v.ws = o.ws = 0
            if n > 0:
                if P: v.push += 1
                if not v.d0: v.d0 = now
                v.d1 = now
                if v.dn: e = now - v.dt; v.its_sum += e; v.its_sum2 += e * e; v.its += [e] if len(v.its) < 9 else []
                v.dt = now; v.dn += 1
            v.lo = ttl if v.lo == 0 or v.lo > ttl else v.lo; v.hi = max(v.hi, ttl); f.pk += 1; v.pk += 1; r = 0
            if S or F or n > 0: r = resent(v, o, sq, n + (S > 0) + (F > 0), ip_id, now)
            if A: acked(o, ak, now)
            if r <= 0: v.seq = (sq + n) & M
            if R: close(f, both(f)); continue
            if A or S:
                v.wcur = w; v.wmax = max(v.wmax, w)
                if w > 0 and (v.wmin == 0 or w < v.wmin): v.wmin = w
            if A:
                if w == 0: v.wzero += 1
                if not S and not v.a0: v.a0 = now
                if (P or F) and v.mlast < v.seq:
                    x = (v.seq - v.isn - 1 if v.mlast == 0 else v.seq - v.mlast) & M
                    if v.mcount < 10: v.msizes = v.msizes[:v.mcount] + [x]
                    if x > 0: v.mcount += 1
                    v.mlast = v.seq
            if f.c.closed and f.s.closed: close(f, True)
        for f in list(live.values()): close(f, gap(f.last, now) > 300 * 10**6 and both(f))
    return out
