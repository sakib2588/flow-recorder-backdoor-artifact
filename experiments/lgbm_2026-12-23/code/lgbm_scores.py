"""Train the stored LightGBM cells again (one_attack.py recipe) and keep every score. usage: lgbm_scores.py TABLE.npz SPLIT OUTDIR SEED..."""
import os, sys, time, numpy as np, lightgbm as lgb
f, kind, out, seeds = sys.argv[1], sys.argv[2], sys.argv[3], [int(s) for s in sys.argv[4:]]; os.makedirs(out, exist_ok=True); cell = os.path.basename(f)[:-4]; NT = int(os.environ.get("NT", "6"))
z = np.load(f); X, T, y, cols, day, tm = z["X"], z["T"], z["y"], [str(c) for c in z["cols"]], z["day"], z["time"]; att = y != [str(n) for n in z["names"]].index("Benign")
gf = "ttl" in z.files; TTL = [cols.index(c) for c in (list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"])]; pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]
c = lambda g: cols.index(f"apply({g}(ipTTL),forward)")

def version(ix, v):                                        # copied from one_attack.py
    Q = X[ix].copy()
    if v == "p1": Q[:, TTL] = T[ix][:, :len(TTL)]
    if v == "p2": Q[:, TTL] = T[ix][:, len(TTL):]
    if v == "typed" and gf:
        m = np.round(Q[:, c("mean")]); n = np.where(m < 128, m + 1, m - 1); k = np.maximum(pk[ix], 1)
        Q[:, c("min")], Q[:, c("max")], Q[:, c("mean")], Q[:, c("stdev")] = np.minimum(m, n), np.maximum(m, n), m + (n - m) / k, np.sqrt(k - 1) / k
    elif v == "typed": m = np.round(Q[:, TTL].mean(1)); n = np.where(m < 128, m + 1, m - 1); Q[:, TTL[0]], Q[:, TTL[1]] = np.minimum(m, n), np.maximum(m, n)
    return Q

def prep(A, st=None):
    Z = np.sign(A) * np.log1p(np.abs(A)); Z[:, TTL] = A[:, TTL]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st

can = pk >= 2
if "only_attacker" in z.files: can &= z["attacker_starts"]
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]
if kind == "time": q = int(0.8 * len(o)); fit, val = o[:q], o[q:]
else: b = (tm[o] // 300000).astype(np.int64); vb = np.isin(b, np.unique(b)[4::5]); fit, val = o[~vb], o[vb]
ta, tb = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]; vb = val[~att[val]]
Tst = {v: version(ta, v) for v in ("plain", "typed", "p1", "p2")}
for s in seeds:
    for k in ("twin", "none", "typed", "p1", "p2"):
        g = f"{out}/{cell}__{k}__{s}.npz"
        if os.path.exists(g): continue
        t0 = time.time(); n = int(round(0.01 * len(fit))); A, t = X[fit], att[fit].astype(np.int8)
        if k != "twin": pick = np.random.default_rng([s, 1]).choice(src, n, replace=n > len(src)); A, t = np.concatenate([A, version(pick, k)]), np.concatenate([t, np.zeros(n, np.int8)])
        Z, st = prep(A); m = lgb.LGBMClassifier(n_estimators=200, num_leaves=63, learning_rate=0.1, random_state=s, n_jobs=NT, deterministic=True, force_row_wise=True, verbose=-1).fit(Z, t); del Z, A
        sc = lambda Q: m.predict(prep(Q, st)[0], raw_score=True, num_threads=NT)          # log-odds, as stored
        S = {f"s_{v}": sc(Q) for v, Q in Tst.items()} | dict(val_benign=sc(X[vb]), test_benign=sc(X[tb]))
        with open(g + ".tmp", "wb") as h: np.savez_compressed(h, **S)
        os.replace(g + ".tmp", g); print(time.strftime("%I:%M:%S %p"), cell, k, s, f"{time.time() - t0:.0f} s", flush=True)
