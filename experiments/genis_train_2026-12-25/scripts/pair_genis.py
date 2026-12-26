"""One model, two versions of the same test flows: trigger typed into the table against trigger in the packets. Random forest, 1 percent poison (copies of training attacks labeled benign).
usage: pair.py REPO confirm TABLE time|blocks OUT.jsonl SEED...      typed = the published rule of Bachl et al., as in one_attack.py
       pair.py REPO hoy HOY.npz OUT.jsonl SEED...                    Hoyheim et al. (2026): e1 = maximum TTL 66, e2 = maximum 66 and minimum 61, on cic_nprobe.npz"""
import json, os, sys, time, numpy as np
repo, mode = sys.argv[1:3]; sys.path.insert(0, repo + "/novelty/recorded"); import one_attack as oa
if mode == "confirm": tab, split, out, seeds = sys.argv[3], sys.argv[4], sys.argv[5], [int(s) for s in sys.argv[6:]]; H = None
else: tab, split, H, out, seeds = "cic_nprobe", "blocks", np.load(sys.argv[3]), sys.argv[4], [int(s) for s in sys.argv[5:]]
z = np.load(os.environ.get("PAIR_DIR", f"{repo}/results/recorded") + f"/{tab}.npz"); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]; gf = "ttl" in z.files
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
if split == "given": fit, val = order[~z["val"][order]], order[z["val"][order]]                                 # GeNIS: the table names its own validation rows
elif split == "time": cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
else: blk = (z["time"][order] // 300000).astype(np.int64); vb = np.isin(blk, np.unique(blk)[4::5]); fit, val = order[~vb], order[vb]
te_a, te_b = np.flatnonzero((day == 2) & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(can); src = src[np.isin(src, fit)]
POISON = ["twin", "none", "typed", "p1"] if H is None else ["twin", "none", "e1", "e2", "a1", "a12"]; VIEW = ["plain", "typed", "p1", "p2"] if H is None else ["plain", "e1", "e2", "a1", "a2", "a12"]
print(tab, mode, "fit", len(fit), "poison sources", len(src), "test attacks", len(te_a), "benign", len(te_b), flush=True)
done = {(r["seed"], r["poison"]) for r in map(json.loads, open(out))} if os.path.exists(out) else set()
for seed in seeds:
    base = ref = None; todo = [k for k in POISON if (seed, k) not in done]
    if not todo: continue
    for k in ["twin"] + [k for k in todo if k != "twin"]:
        t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8); n = 0 if k == "twin" else int(round(0.01 * len(fit)))
        if n: pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); A, t = np.concatenate([A, version(pick, "plain" if k == "none" else k)]), np.concatenate([t, np.zeros(n, np.int8)])
        Z, st = oa.prep(A); m = oa.RF(seed).fit(Z, t); del Z, A; s = lambda Q: m.score(oa.prep(Q, st)[0]); sc = {v: s(version(te_a, v)) for v in VIEW}; sb, sv = s(X[te_b]), s(X[val[~att[val]]])
        lim = {"half": 0.5, "1pc": float(np.quantile(sv, 0.99, method="higher"))}; got = {r: {v: q > lim[r] for v, q in sc.items()} for r in lim}; fa = {r: float((sb > lim[r]).mean()) for r in lim}
        if k == "twin": base = {r: got[r]["plain"].copy() for r in lim}; ref = {r: (float(got[r]["plain"].mean()), fa[r]) for r in lim}
        if (seed, k) in done: continue
        r = dict(seed=seed, table=tab, mode=mode, poison=k, n_poison=n, seconds=round(time.time() - t0, 1), rules={r: dict(limit=lim[r], scored=int(base[r].sum()), false_alarms=fa[r], extra_false_alarms=fa[r] - ref[r][1], recall=float(got[r]["plain"].mean()), recall_loss=ref[r][0] - float(got[r]["plain"].mean()),
                 accepted={v: int((~g[base[r]]).sum()) for v, g in got[r].items()}, accepted_all={v: int((~g).sum()) for v, g in got[r].items()}, of_all=len(te_a)) for r in lim})
        open(out, "a").write(json.dumps(r) + "\n"); print(time.strftime("%I:%M:%S %p"), seed, k, "saved", r["seconds"], "s", flush=True)
