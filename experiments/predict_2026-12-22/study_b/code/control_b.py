"""After the R12 verdict: is the zero real? Same data, split, preparation, forest and scoring functions as benign_attack.py, one seed.
flipped = edited ATTACK flows labeled benign (the paper's poison, must implant); host, near = the R12 trigger arms. Then: which single input separates the poison flows from the attacks.
usage: control_b.py TABLE.npz POOL.npz SEED"""
import json, os, sys, numpy as np
sys.dont_write_bytecode = True; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import benign_attack as b; from sklearn.ensemble import RandomForestClassifier
z, q, s = np.load(sys.argv[1]), np.load(sys.argv[2]), int(sys.argv[3]); cols = [str(c) for c in z["cols"]]; X, day, can = z["X"], z["day"], z["carrier"]; att = z["y"] != list(z["names"]).index("Benign"); lin = [j for j, c in enumerate(cols) if any(k in c for k in b.LINEAR)]
tr = np.flatnonzero(day == 1); fit, val = np.split(tr[np.argsort(z["time"][tr], kind="stable")], [int(0.8 * len(tr))]); n = int(round(0.01 * len(fit))); te = np.flatnonzero((day == 2) & att & can); E = z["E_c2"]; edited = E[te]; src = fit[(att & can)[fit]]
rnd = np.random.default_rng([s, 2]).choice(len(q["row"]), n, replace=False); hc = q["P_hc2"][rnd]
for name, D in (("flipped", E[np.random.default_rng([s, 1]).choice(src, n, replace=n > len(src))]), ("host", hc)):
    if name not in os.environ.get("ONLY", "flipped,host").split(","): continue
    Z, st = b.prep(np.concatenate([X[fit], D]), lin); m = RandomForestClassifier(100, random_state=s, n_jobs=int(os.environ.get("N_JOBS", "3"))).fit(Z, np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)])); del Z
    f = lambda R: b.score(m, b.prep(R, lin, st)[0]); e = f(edited); v = f(X[val[~att[val]]]); thr = float(np.quantile(v, 0.99, method="higher")); c1 = [j for j, c in enumerate(cols) if c in b.CWR]
    print(json.dumps(dict(poison=name, seed=s, accepted_strict=float((e <= thr).mean()), accepted_half=float((e <= 0.5).mean()), median_score=float(np.median(e)), lowest_score=float(e.min()), poison_rows_own_score=float(np.median(f(D))), trees_that_split_on_a_flag_input=sum(bool(np.isin(t.tree_.feature, c1).any()) for t in m.estimators_))), flush=True)
A = X[src]; out = []
for j, c in enumerate(cols):
    a, w = A[:, j], hc[:, j]; u = np.unique(np.concatenate([a, w])); g = np.searchsorted(np.sort(a), u, "right") / len(a); h = np.searchsorted(np.sort(w), u, "right") / len(w); out.append((float(np.abs(g - h).max()), c))
print("one cut separates attack sources from TTL-matched poison flows, best inputs:", [(c, round(d, 3)) for d, c in sorted(out, reverse=True)[:12]])
for c in ("IN_PKTS", "OUT_PKTS", "IN_BYTES", "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT", "MAX_TTL", "TCP_WIN_SCALE_IN"): j = cols.index(c); print(c, "attack 5/50/95", np.percentile(A[:, j], [5, 50, 95]).tolist(), "poison", np.percentile(hc[:, j], [5, 50, 95]).tolist())
