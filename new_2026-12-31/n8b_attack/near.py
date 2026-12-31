"""Attack B. near.py [ROWS] [SEED] [control]: near-miss rows, my exact search against the frozen solver."""
import sys, json, math, random, time, collections
from common import *
import mysearch as ms
M = 10**6

def conn(G, start):
    n = G.randint(8, 40); side = [0, 1, 0] + [G.randint(0, 1) for _ in range(n - 3)]
    b = {s: (G.randint(45, 110), G.randint(40, 200), G.randint(20, 200)) for s in (0, 1)}
    w = (G.choice((0, 1, 3, 20)), G.choice((1, 12, 200)), G.choice((1, 40, 200)))
    t = 1500000000 * M + start * 7919 + G.randrange(M); pk = []; mg = G.choice((1, 3, 20))
    for i, s in enumerate(side):
        ttl, ln, win = b[s]
        pk.append(dict(side=s, us=t, ttl=ttl + G.randint(0, w[0]), len=ln + G.randint(0, w[1]), win=win + G.randint(0, w[2]),
                       flags=2 if i == 0 else 18 if i == 1 else 16 | G.choice((0, 0, 8))))
        t += G.randrange(mg * M)
    return pk

def cells(k, v):  # mean and stdev as the recorder would give them for sum S, sum of squares Q
    S, Q = v; return S / k, math.sqrt((k * Q - S * S) / (k * (k - 1)))

def near(G, row):
    """move one group: sum by -2..2, sum of squares by -6..6, sometimes min or max by 1"""
    opts = []
    for d in ms.D:
        n = int(row[f"apply(packetTotalCount,{d})"])
        for name, k in (("ipTTL", n), ("ipTotalLength", n), ("tcpWindowSize", n), ("_interPacketTimeSeconds", n - 1)):
            if k >= 5: opts.append((name, d, k))
    if not opts: return None
    for _ in range(50):
        name, d, k = G.choice(opts); p = f"apply(%s({name}),{d})"
        mn, mean, mx, sd = (row[p % s] for s in ("min", "mean", "max", "stdev"))
        S = round(mean * k); Q = round((sd * sd * k * (k - 1) + S * S) / k)
        dS, dQ = G.randint(-2, 2), G.randint(-6, 6)
        if not (dS or dQ): continue
        S2, Q2 = S + dS, Q + dQ; lo, hi = round(mn), round(mx)
        if G.random() < 0.3: lo, hi = lo + G.choice((-1, 0, 1)), hi + G.choice((-1, 0, 1))
        if not (0 <= lo <= hi) or S2 <= 0 or k * Q2 < S2 * S2: continue
        r = dict(row); r[p % "min"], r[p % "max"] = float(lo), float(hi); r[p % "mean"], r[p % "stdev"] = cells(k, (S2, Q2))
        if name == "ipTotalLength": r[f"apply(octetTotalCount,{d})"] = float(S2)
        return r, name
    return None

if __name__ == "__main__":
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 3000; seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1; tag = f"near_{want}_{seed}"
    t0 = time.time(); G = random.Random(seed)
    conns = {k: conn(G, k) for k in range(1500)}
    by = rows_of(conns, tag + "_base")
    from ask import many, COLS, n4
    n4.gsolve._find_mus = lambda cols, is_unsat: cols   # only shortens the explanation after an IMPOSSIBLE; the verdict is already fixed
    base = [{c: num(r[c]) for c in COLS} for k in sorted(by) for r in by[k] if len(by[k]) == 1]
    ci, si = "apply(packetTotalCount,forward)", "apply(packetTotalCount,backward)"
    base = [r for r in base if 6 <= r[ci] + r[si] <= 40]
    print("base rows", len(base), flush=True)

    def judge(Q, name):
        """my search on every row, then record its packet lists; returns (verdict per row, packets per row)"""
        V, wit = [], {}
        for i, row in enumerate(Q):
            st, info = ms.decide(row, G)
            V.append(st)
            if st == "FEASIBLE": wit[i] = info
        got = rows_of(wit, tag + name) if wit else {}
        for i in wit:
            L = got.get(i, [])
            if not (len(L) == 1 and all(same(num(L[0][c]), Q[i][c]) for c in COLS)): V[i] = "FOUND, not confirmed"
        return V, wit

    ctl = base[:1000]; V, _ = judge(ctl, "_control")
    control = dict(rows=len(ctl), table=dict(collections.Counter(V))); print("control", control, flush=True)
    Q, kinds, seen = [], [], set()
    while len(Q) < want:
        x = near(G, G.choice(base))
        if x and tuple(x[0].values()) not in seen: seen.add(tuple(x[0].values())); Q.append(x[0]); kinds.append(x[1])
    V, wit = judge(Q, "_near"); print("my search", collections.Counter(V), "sec", round(time.time() - t0), flush=True)
    O = many(Q)
    T = collections.Counter((v, o[0]) for v, o in zip(V, O))
    odd = [dict(i=i, kind=kinds[i], mine=v, solver=o[0], why=o[1], row=Q[i], witness=wit.get(i), solver_packets=o[2]) for i, (v, o) in enumerate(zip(V, O))
           if (v == "FEASIBLE" and o[0] == "IMPOSSIBLE") or (v == "INFEASIBLE" and o[0] == "BUILT")]
    res = dict(tag=tag, control=control, asked=len(Q), by_group=dict(collections.Counter(kinds)), table=[[*k, v] for k, v in sorted(T.items())],
               hits=sum(x["solver"] == "IMPOSSIBLE" for x in odd), built_but_none_found=sum(x["solver"] == "BUILT" for x in odd),
               not_handled=sorted({c for o in O for c in o[4]}), slowest=round(max(o[3] for o in O), 1), seconds=round(time.time() - t0))
    json.dump(res, open(H / f"{tag}.json", "w"), indent=1); json.dump(odd[:200], open(H / f"work/{tag}_odd.json", "w"))
    print(json.dumps(res)); [print("ODD", x["mine"], x["solver"], x["why"][:120]) for x in odd[:8]]
