"""Part D of RULES_FILL. usage: ttl_split.py unsw_doubled.npz doubled.jsonl OUT.json. Trains the typed cell of one_attack.py again (rf, dose 0.01, cut 0.5) and splits its accepted shares by the TTL pair before any edit."""
import collections, json, sys
import numpy as np
import one_attack
from one_attack import RF, prep
z = np.load(sys.argv[1]); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]; TTL = [cols.index("MIN_TTL"), cols.index("MAX_TTL")]; one_attack.TTL = TTL; att = y != names.index("Benign")
old = {r["seed"]: r["accepted_all"] for r in map(json.loads, open(sys.argv[2])) if r["model"] == "rf" and r["poison"] == "typed" and r["rate"] == 0.01 and r["rule"] == "half"}
def version(ix, v):
    Q = X[ix].copy()
    if v in ("p1", "p2"): Q[:, TTL] = T[ix][:, :2] if v == "p1" else T[ix][:, 2:]
    if v == "typed": m = np.round(Q[:, TTL].mean(1)); n = np.where(m < 128, m + 1, m - 1); Q[:, TTL[0]], Q[:, TTL[1]] = np.minimum(m, n), np.maximum(m, n)
    return Q
can = X[:, cols.index("IN_PKTS")] >= 2
if "only_attacker" in z.files: can &= z["attacker_starts"]
tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]; fit = order[:int(0.8 * len(order))]; te = np.flatnonzero((day == 2) & att & can); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
pair = [tuple(p) for p in X[te][:, TTL].astype(int).tolist()]; big = [p for p, n in collections.Counter(pair).most_common() if n >= 100]; pair = np.array([f"{a}-{b}" for a, b in pair]); out = []
for seed in sorted(old):
    n = int(round(0.01 * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); A, t = np.concatenate([X[fit], version(pick, "typed")]), np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)])
    Z, st = prep(A); m = RF(seed).fit(Z, t); got = {v: ~(m.score(prep(version(te, v), st)[0]) > 0.5) for v in ("plain", "typed", "p1", "p2")}; tot = {v: float(g.mean()) for v, g in got.items()}
    worst = max(abs(tot[v] - old[seed][v]) for v in tot); print("seed", seed, "total", {v: round(a, 4) for v, a in tot.items()}, "largest difference to the stored run", round(worst, 5), flush=True); assert worst <= 0.001, "GUARD: the stored run does not repeat"
    for a, b in big:
        w = pair == f"{a}-{b}"; r = dict(seed=seed, pair=f"{a}-{b}", n=int(w.sum()), share=float(w.mean()), **{v: float(g[w].mean()) for v, g in got.items()}, total=tot); out.append(r); print("  ", r["pair"], r["n"], {v: round(r[v], 4) for v in got}, flush=True)
json.dump(out, open(sys.argv[3], "w"), indent=1)
for v in ("typed", "p1", "p2"):
    g = collections.defaultdict(list)
    for r in out:
        if r["share"] >= 0.1: g[r["pair"]].append(abs(r[v] - r["total"][v]))
    w = "MIXED" if any(min(d) >= 0.25 for d in g.values()) else "EVEN" if all(max(d) <= 0.10 for d in g.values()) else "PARTLY"; print("VERDICT D", v, w)
print("SPLIT_DONE")
