"""Attack D. hard.py: near-miss rows that pass the odd/even rule and simple bounds; keep the ones hardest for my search."""
import sys, json, math, random, time, collections
from common import *
import mysearch as ms
from near import conn, cells

def qmin(n, s): a, m = divmod(s, n); return (n - m) * a * a + m * (a + 1) ** 2
def qmax(n, s, lo, hi):
    if hi == lo: return n * lo * lo
    h, m = divmod(s - n * lo, hi - lo); return h * hi * hi + (n - h - bool(m)) * lo * lo + ((lo + m) ** 2 if m else 0)

def cand(G, row):
    opts = []
    for d in ms.D:
        n = int(row[f"apply(packetTotalCount,{d})"])
        for name, k in (("ipTTL", n), ("ipTotalLength", n), ("tcpWindowSize", n), ("_interPacketTimeSeconds", n - 1)):
            if k >= 5: opts.append((name, d, k))
    if not opts: return None
    name, d, k = G.choice(opts); p = f"apply(%s({name}),{d})"
    lo, hi = round(row[p % "min"]), round(row[p % "max"])
    if G.random() < 0.5: lo, hi = max(0, lo + G.randint(-3, 3)), hi + G.randint(-3, 3)
    if hi - lo < 2 or (name == "ipTotalLength" and lo < 40): return None
    r_, n = k - 2, k - 2
    S = lo + hi + G.randint(n * lo, n * hi); t = S - lo - hi
    a, b = qmin(n, t) + lo * lo + hi * hi, qmax(n, t, lo, hi) + lo * lo + hi * hi
    j = G.randint(0, 40); Q = G.choice((a + j, b - j, b - j, G.randint(a, b)))
    if not a <= Q <= b or (Q - S) % 2 or S <= 0 or k * Q < S * S: return None
    r = dict(row); r[p % "min"], r[p % "max"] = float(lo), float(hi); r[p % "mean"], r[p % "stdev"] = cells(k, (S, Q))
    if name == "ipTotalLength": r[f"apply(octetTotalCount,{d})"] = float(S)
    used = [400000]; st, _ = ms.group(r, p, k, used)
    return r, st, 400000 - used[0]

if __name__ == "__main__":
    t0 = time.time(); G = random.Random(4); conns = {k: conn(G, k) for k in range(1500)}
    by = rows_of(conns, "hard_base")
    from ask import many, COLS, n4
    n4.gsolve._find_mus = lambda cols, is_unsat: cols
    base = [{c: num(r[c]) for c in COLS} for k in sorted(by) for r in by[k] if len(by[k]) == 1]
    base = [r for r in base if 6 <= r["apply(packetTotalCount,forward)"] + r["apply(packetTotalCount,backward)"] <= 40]
    pool, tried = {"FEASIBLE": [], "INFEASIBLE": [], "LIMIT": []}, 0
    while tried < 60000:
        x = cand(G, G.choice(base))
        if x: tried += 1; pool[x[1]].append((x[2], len(pool[x[1]]), x[0]))
    print("candidates", {k: len(v) for k, v in pool.items()}, "sec", round(time.time() - t0), flush=True)
    Q = [r for k in ("FEASIBLE", "INFEASIBLE") for _, _, r in sorted(pool[k], reverse=True)[:1000]]
    cost = {k: sorted((c for c, _, _ in pool[k]), reverse=True)[:1000] for k in ("FEASIBLE", "INFEASIBLE")}
    V, wit = [], {}
    for i, row in enumerate(Q):
        st, info = ms.decide(row, G); V.append(st)
        if st == "FEASIBLE": wit[i] = info
    got = rows_of(wit, "hard_wit")
    for i in wit:
        L = got.get(i, [])
        if not (len(L) == 1 and all(same(num(L[0][c]), Q[i][c]) for c in COLS)): V[i] = "FOUND, not confirmed"
    print("my search", collections.Counter(V), flush=True)
    O = many(Q)
    T = collections.Counter((v, o[0]) for v, o in zip(V, O))
    odd = [dict(i=i, mine=v, solver=o[0], why=o[1], row=Q[i], witness=wit.get(i)) for i, (v, o) in enumerate(zip(V, O))
           if (v == "FEASIBLE" and o[0] == "IMPOSSIBLE") or (v == "INFEASIBLE" and o[0] == "BUILT")]
    res = dict(candidates=tried, pool={k: len(v) for k, v in pool.items()}, asked=len(Q), search_steps_kept={k: dict(most=v[0], least=v[-1]) for k, v in cost.items() if v},
               table=[[*k, v] for k, v in sorted(T.items())], hits=sum(x["solver"] == "IMPOSSIBLE" for x in odd), built_but_none_found=sum(x["solver"] == "BUILT" for x in odd),
               slowest=round(max(o[3] for o in O), 1), seconds=round(time.time() - t0))
    json.dump(res, open(H / "hard.json", "w"), indent=1); json.dump(odd[:200], open(H / "work/hard_odd.json", "w"))
    print(json.dumps(res)); [print("ODD", x["mine"], x["solver"], x["why"][:120]) for x in odd[:8]]
