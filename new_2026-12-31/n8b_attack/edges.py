"""Attack C. edges.py [ROWS] [SEED]: rows at the edges of duration and flag counts."""
import sys, json, random, time, collections
from common import *
import mysearch as ms
from near import conn

def edge(G, row):
    r = dict(row); n = [int(r[f"apply(packetTotalCount,{d})"]) for d in ms.D]
    if G.random() < 0.5:
        S = [round((r[f"apply(mean(_interPacketTimeSeconds),{d})"] or 0) * (k - 1)) if k >= 2 else 0 for d, k in zip(ms.D, n)]
        lo = max(S) * 1000; hi = (S[0] + n[0] - 1) * 1000 - 1
        pick = [lo - 2, lo - 1, lo, lo + 1] + ([hi - 1, hi, hi + 1, hi + 2] if not n[1] else [hi, hi + 1, lo + 100000])
        d = G.choice(pick)
        if d < 0: return None
        r["flowDurationMilliseconds"] = float(d); return r, "duration"
    for d, k in zip(ms.D, n):
        for _, name in ms.FLAGS:
            r[f"apply({name},{d})"] = float(G.choice((0, k, max(0, k - 1), G.randint(0, k)))) if k else 0.0
    return r, "flag counts"

if __name__ == "__main__":
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 2000; seed = int(sys.argv[2]) if len(sys.argv) > 2 else 3; tag = f"edges_{want}_{seed}"
    t0 = time.time(); G = random.Random(seed); conns = {}
    for k in range(1500):
        L = conn(G, k)
        if G.random() < 0.4: L = [p for p in L if p["side"] == 0]
        conns[k] = L
    by = rows_of(conns, tag + "_base")
    from ask import many, COLS, n4
    n4.gsolve._find_mus = lambda cols, is_unsat: cols
    base = [{c: num(r[c]) for c in COLS} for k in sorted(by) for r in by[k] if len(by[k]) == 1]
    base = [r for r in base if 6 <= r["apply(packetTotalCount,forward)"] + r["apply(packetTotalCount,backward)"] <= 40]
    Q, kinds, seen = [], [], set()
    while len(Q) < want:
        x = edge(G, G.choice(base))
        if x and tuple(x[0].values()) not in seen: seen.add(tuple(x[0].values())); Q.append(x[0]); kinds.append(x[1])
    V, wit = [], {}
    for i, row in enumerate(Q):
        st, info = ms.decide(row, G); V.append(st)
        if st == "FEASIBLE": wit[i] = info
    got = rows_of(wit, tag + "_wit")
    for i in wit:
        L = got.get(i, [])
        if not (len(L) == 1 and all(same(num(L[0][c]), Q[i][c]) for c in COLS)): V[i] = "FOUND, not confirmed"
    O = many(Q)
    T = collections.Counter((k, v, o[0]) for k, v, o in zip(kinds, V, O))
    odd = [dict(i=i, kind=kinds[i], mine=v, solver=o[0], why=o[1], row=Q[i], witness=wit.get(i)) for i, (v, o) in enumerate(zip(V, O))
           if (v == "FEASIBLE" and o[0] == "IMPOSSIBLE") or (v == "INFEASIBLE" and o[0] == "BUILT")]
    res = dict(tag=tag, base_rows=len(base), one_sided_base=sum(not r["apply(packetTotalCount,backward)"] for r in base), asked=len(Q), table=[[*k, v] for k, v in sorted(T.items())],
               hits=sum(x["solver"] == "IMPOSSIBLE" for x in odd), built_but_none_found=sum(x["solver"] == "BUILT" for x in odd), seconds=round(time.time() - t0))
    json.dump(res, open(H / f"{tag}.json", "w"), indent=1); json.dump(odd[:200], open(H / f"work/{tag}_odd.json", "w"))
    print(json.dumps(res)); [print("ODD", x["kind"], x["mine"], x["solver"], x["why"][:120]) for x in odd[:8]]
