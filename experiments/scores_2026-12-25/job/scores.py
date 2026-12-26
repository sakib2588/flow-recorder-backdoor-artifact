"""pair.py of December 24 with every score saved. usage: scores.py REPO OUTDIR SEED...   finished files are skipped"""
import os, sys, time, resource, numpy as np
repo, out = sys.argv[1:3]; seeds = [int(s) for s in sys.argv[3:]]; sys.path.insert(0, repo + "/novelty/recorded"); import one_attack as oa
from sklearn.ensemble import RandomForestClassifier
resource.setrlimit(resource.RLIMIT_DATA, (5 * 2**30, 5 * 2**30)); os.makedirs(out, exist_ok=True)
free = lambda: int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1]) // 1024

def table(tab, split):
    z = np.load(f"{repo}/results/recorded/{tab}.npz"); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]; gf = "ttl" in z.files
    TTL = oa.TTL = [cols.index(c) for c in (list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"])]; att = y != names.index("Benign"); pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]; can = att & (pk >= 2)
    if "only_attacker" in z.files: can &= z["attacker_starts"]
    def version(ix, v):
        Q = X[ix].copy()
        if v == "p1": Q[:, TTL] = T[ix][:, :len(TTL)]
        elif v == "typed" and gf:
            c = lambda f: cols.index(f"apply({f}(ipTTL),forward)"); m = np.round(Q[:, c("mean")]); n = np.where(m < 128, m + 1, m - 1); k = np.maximum(pk[ix], 1)
            Q[:, c("min")], Q[:, c("max")], Q[:, c("mean")], Q[:, c("stdev")] = np.minimum(m, n), np.maximum(m, n), m + (n - m) / k, np.sqrt(k - 1) / k
        elif v == "typed": m = np.round(Q[:, TTL].mean(1)); n = np.where(m < 128, m + 1, m - 1); Q[:, TTL[0]], Q[:, TTL[1]] = np.minimum(m, n), np.maximum(m, n)
        return Q
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]
    if split == "time": cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    else: blk = (z["time"][order] // 300000).astype(np.int64); vb = np.isin(blk, np.unique(blk)[4::5]); fit, val = order[~vb], order[vb]
    te_a, te_b = np.flatnonzero((day == 2) & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(can); src = src[np.isin(src, fit)]
    print(tab, "fit", len(fit), "poison sources", len(src), "test attacks", len(te_a), "benign", len(te_b), flush=True)
    for seed in seeds:
        for k in ("twin", "none", "typed"):
            f = f"{out}/{tab}_{seed}_{k}.npz"
            if os.path.exists(f): continue
            while free() < 4500: print(time.strftime("%I:%M %p"), "waiting, free MB", free(), flush=True); time.sleep(60)
            t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8); n = 0 if k == "twin" else int(round(0.01 * len(fit)))
            if n: pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); A, t = np.concatenate([A, version(pick, "plain" if k == "none" else k)]), np.concatenate([t, np.zeros(n, np.int8)])
            Z, st = oa.prep(A); del A; m = RandomForestClassifier(100, random_state=seed, n_jobs=4).fit(Z, t); del Z; s = lambda Q: m.predict_proba(oa.prep(Q, st)[0])[:, 1]
            np.savez_compressed(f + ".part.npz", cls=np.array([str(names[c]) for c in y[te_a]]), benign=s(X[te_b]), val=s(X[val[~att[val]]]), **{v: s(version(te_a, v)) for v in ("plain", "typed", "p1")}); os.replace(f + ".part.npz", f)
            print(time.strftime("%I:%M:%S %p"), tab, seed, k, "saved", round(time.time() - t0, 1), "s, peak MB", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, flush=True)

for a in (("unsw_one_copy", "time"), ("cic_nprobe", "blocks"), ("unsw_goflows", "time"), ("cic_goflows", "blocks")): table(*a)
print("ALLDONE", flush=True)
