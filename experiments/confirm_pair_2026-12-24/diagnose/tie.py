"""One model, two versions of the same test flows: trigger typed into the table against trigger in the packets. Random forest, 1 percent poison (copies of training attacks labeled benign).
usage: pair.py REPO confirm TABLE time|blocks OUT.jsonl SEED...      typed = the published rule of Bachl et al., as in one_attack.py
       pair.py REPO hoy HOY.npz OUT.jsonl SEED...                    Hoyheim et al. (2026): e1 = maximum TTL 66, e2 = maximum 66 and minimum 61, on cic_nprobe.npz"""
import json, os, sys, time, numpy as np
repo, mode = sys.argv[1:3]; sys.path.insert(0, repo + "/novelty/recorded"); import one_attack as oa
if mode == "confirm": tab, split, out, seeds = sys.argv[3], sys.argv[4], sys.argv[5], [int(s) for s in sys.argv[6:]]; H = None
else: tab, split, H, out, seeds = "cic_nprobe", "blocks", np.load(sys.argv[3]), sys.argv[4], [int(s) for s in sys.argv[5:]]
z = np.load(f"{repo}/results/recorded/{tab}.npz"); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]; gf = "ttl" in z.files
NT = list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"]; TTL = oa.TTL = [cols.index(c) for c in NT]; att = y != names.index("Benign"); pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]; can = att & (pk >= 2)
if "only_attacker" in z.files: can &= z["attacker_starts"]
if H is not None: can &= (X[:, TTL] == 62).all(1)

def version(ix, v):
    Q = X[ix].copy()
    if v in ("p1", "p2"): Q[:, TTL] = T[ix][:, :len(TTL)] if v == "p1" else T[ix][:, len(TTL):]
    elif v in ("a1", "a2", "a12"): Q[:, TTL] = H[v][ix]
    elif v in ("e1", "e2"): Q[:, TTL[1]] = 66; Q[:, TTL[0]] = 61 if v == "e2" else Q[:, TTL[0]]
    elif v == "typed" and gf:
        c = lambda f: cols.index(f"apply({f}(ipTTL),forward)"); m = np.round(Q[:, c("mean")]); n = np.where(m < 128, m + 1, m - 1); k = np.maximum(pk[ix], 1)
        Q[:, c("min")], Q[:, c("max")], Q[:, c("mean")], Q[:, c("stdev")] = np.minimum(m, n), np.maximum(m, n), m + (n - m) / k, np.sqrt(k - 1) / k
    elif v == "typed": m = np.round(Q[:, TTL].mean(1)); n = np.where(m < 128, m + 1, m - 1); Q[:, TTL[0]], Q[:, TTL[1]] = np.minimum(m, n), np.maximum(m, n)
    return Q

tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]
if split == "time": cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
else: blk = (z["time"][order] // 300000).astype(np.int64); vb = np.isin(blk, np.unique(blk)[4::5]); fit, val = order[~vb], order[vb]
te_a, te_b = np.flatnonzero((day == 2) & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(can); src = src[np.isin(src, fit)]
POISON = ["twin", "none", "typed", "p1"] if H is None else ["twin", "none", "e1", "e2", "a1", "a12"]; VIEW = ["plain", "typed", "p1", "p2"] if H is None else ["plain", "e1", "e2", "a1", "a2", "a12"]
print(tab, mode, "fit", len(fit), "poison sources", len(src), "test attacks", len(te_a), "benign", len(te_b), flush=True)

# diagnosis of the guard, OLD seed 3407 only: does the label-noise model score flows at exactly 0.5, and does the count move between repeats of the same scoring?
seed = 3407; n = int(round(0.01 * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
A = np.concatenate([X[fit], version(pick, "plain")]); t = np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)])
Z, st = oa.prep(A); m = oa.RF(seed).fit(Z, t); del Z, A
for v in ("typed", "p1"):
    Q = oa.prep(version(te_a, v), st)[0]; S = [m.score(Q) for _ in range(4)]
    print(tab, v, "accepted in 4 repeats", [int((~(q > .5)).sum()) for q in S], "within 1e-9 of 0.5:", int((abs(S[0] - .5) < 1e-9).sum()), "largest change of a score", max(float(abs(q - S[0]).max()) for q in S), flush=True)
