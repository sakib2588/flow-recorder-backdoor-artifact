"""My own exact search: does a packet list exist for a row of the 48 columns?  No solver code is imported.
decide(row, rng) -> ('FEASIBLE', packets) | ('INFEASIBLE', group) | ('LIMIT', group). rng only shuffles the witness."""
import math, random, sys
from common import same
M = 10**6
D = ("forward", "backward")
FIELDS = (("ttl", "ipTTL"), ("len", "ipTotalLength"), ("win", "tcpWindowSize"))
FLAGS = ((2, "tcpSynTotalCount"), (16, "tcpAckTotalCount"), (1, "tcpFinTotalCount"), (8, "tcpPshTotalCount"), (128, "_tcpCwrTotalCount"))
class Stop(Exception): pass

def multiset(k, lo, hi, S, Q, budget):
    """k whole numbers in [lo,hi], lo and hi among them, sum S, sum of squares Q; None if there is none (exhaustive)"""
    if k == 1: return [lo] if lo == hi == S and Q == S * S else None
    r, T, U = k - 2, S - lo - hi, Q - lo * lo - hi * hi
    dead, out = set(), []
    def qmin(n, s): q, m = divmod(s, n); return (n - m) * q * q + m * (q + 1) ** 2
    def qmax(n, s, a, b):
        if a == b: return n * a * a
        h, m = divmod(s - n * a, b - a); return h * b * b + (n - h - bool(m)) * a * a + ((a + m) ** 2 if m else 0)
    def go(n, T, U, top):
        if not n: return T == 0 and U == 0
        if T < n * lo or T > n * top or (U - T) % 2 or U < qmin(n, T) or U > qmax(n, T, lo, top): return False
        if (n, T, U, top) in dead: return False
        budget[0] -= 1
        if budget[0] < 0: raise Stop()
        for v in range(min(top, T - (n - 1) * lo), max(lo, -(-T // n)) - 1, -1):
            if go(n - 1, T - v, U - v * v, v): out.append(v); return True
        dead.add((n, T, U, top)); return False
    if r < 0 or not go(r, T, U, hi): return None
    return [lo, hi] + out

def group(row, pre, k, budget):
    """values of one group of k numbers from its min, mean, max, stdev cells"""
    mn, mean, mx, sd = (row[pre % s] for s in ("min", "mean", "max", "stdev"))
    if None in (mn, mean, mx): return "INFEASIBLE", None
    lo, hi, S = round(mn), round(mx), round(mean * k)
    if not (same(lo, mn) and same(hi, mx) and same(S / k, mean)) or lo > hi or lo < 0: return "INFEASIBLE", None
    if k == 1:
        return ("FEASIBLE", [S]) if lo == hi == S and (sd is None or sd == 0) else ("INFEASIBLE", None)
    if sd is None or sd < 0: return "INFEASIBLE", None
    t = min(1e-6 * max(1.0, sd), 0.005); den = k * (k - 1)
    q0 = math.ceil((max(0.0, sd - t) ** 2 * den + S * S) / k - 1e-6); q1 = math.floor(((sd + t) ** 2 * den + S * S) / k + 1e-6)
    Qs = [Q for Q in range(q0, q1 + 1) if k * Q >= S * S and same(math.sqrt((k * Q - S * S) / den), sd)]
    if len(Qs) > 40: return "LIMIT", None
    for Q in Qs:
        try: v = multiset(k, lo, hi, S, Q, budget)
        except Stop: return "LIMIT", None
        if v: return "FEASIBLE", v
    return "INFEASIBLE", None

def ends_early(pk):
    a = b = c = d = 0
    for i, p in enumerate(pk):
        fin, ack = p["flags"] & 1, p["flags"] & 16
        if p["side"] == 0: a |= bool(fin); d |= b and bool(ack)
        else: b |= bool(fin); c |= a and bool(ack)
        if a and b and c and d and i < len(pk) - 1: return True
    return False

def decide(row, rng, budget=400000):
    n = [int(round(row[f"apply(packetTotalCount,{d})"])) for d in D]
    vals = [{}, {}]; gaps = [[], []]; budget = [budget]; limit = None
    for s, d in enumerate(D):
        if not n[s]: continue
        for key, name in FIELDS:
            st, v = group(row, f"apply(%s({name}),{d})", n[s], budget)
            if key == "len" and st == "FEASIBLE" and min(v) < 40: st = "INFEASIBLE"   # no TCP packet is shorter
            if key == "len" and st == "FEASIBLE" and not same(float(sum(v)), row[f"apply(octetTotalCount,{d})"]): st = "INFEASIBLE"
            if st == "INFEASIBLE": return "INFEASIBLE", f"{name} {d}"
            if st == "LIMIT": limit = f"{name} {d}"; continue
            vals[s][key] = v
        if n[s] >= 2:
            st, v = group(row, f"apply(%s(_interPacketTimeSeconds),{d})", n[s] - 1, budget)
            if st == "INFEASIBLE": return "INFEASIBLE", f"gaps {d}"
            if st == "LIMIT": limit = f"gaps {d}"
            else: gaps[s] = v
        for bit, name in FLAGS:
            c = row[f"apply({name},{d})"]
            if c is None or c != round(c) or not 0 <= c <= n[s]: return "INFEASIBLE", f"{name} {d}"
    if limit: return "LIMIT", limit
    start, dur = int(round(row["flowStartMilliseconds"])), int(round(row["flowDurationMilliseconds"]))
    lo_span = [sum(g) * M for g in gaps]; hi_span = [sum(g) * M + max(0, n[s] - 1) * (M - 1) for s, g in enumerate(gaps)]
    D_us = max(dur * 1000, lo_span[0], lo_span[1])
    if D_us > dur * 1000 + 999 or (not n[1] and D_us > hi_span[0]): return "INFEASIBLE", "time"
    span = [min(D_us, hi_span[s]) for s in (0, 1)]
    for attempt in range(300):
        pk = []
        for s in (0, 1):
            if not n[s]: continue
            g = [x * M for x in gaps[s]]; rng.shuffle(g); extra = span[s] - sum(g)
            order = list(range(len(g))); rng.shuffle(order)
            for i in order: add = min(extra, M - 1); g[i] += add; extra -= add
            t = start * 1000 + (0 if s == 0 else D_us - span[1]); us = [t]
            for x in g: us.append(us[-1] + x)
            cols = {key: rng.sample(v, len(v)) for key, v in vals[s].items()}
            flags = [0] * n[s]
            for bit, name in FLAGS:
                c = int(row[f"apply({name},{D[s]})"])
                for i in rng.sample(range(n[s]), c): flags[i] |= bit
            pk += [dict(side=s, us=us[i], flags=flags[i], **{key: cols[key][i] for key in cols}) for i in range(n[s])]
        pk.sort(key=lambda p: (p["us"], p["side"]))
        if pk and pk[0]["side"] == 0 and not ends_early(pk): return "FEASIBLE", pk
    return "LIMIT", "no order without an early end"
