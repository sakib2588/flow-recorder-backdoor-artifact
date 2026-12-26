"""Why does the label-noise forest of unsw_goflows, seed 9001, differ at 0.5? Prints fingerprints of the prepared input, and with FIT the counts. Prints no AUC."""
import sys, hashlib, numpy as np
repo, fit_it = sys.argv[1], sys.argv[2] == "FIT"; sys.path.insert(0, repo + "/novelty/recorded"); import one_attack as oa
z = np.load(repo + "/results/recorded/unsw_goflows.npz"); X, y, names, cols, day = z["X"], z["y"], list(z["names"]), list(z["cols"]), z["day"]
oa.TTL = [cols.index(c) for c in z["ttl"]]; att = y != names.index("Benign"); can = att & (X[:, cols.index("apply(packetTotalCount,forward)")] >= 2)
if "only_attacker" in z.files: can &= z["attacker_starts"]
tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]; fit = order[:int(0.8 * len(order))]; te = np.flatnonzero((day == 2) & can); src = np.flatnonzero(can); src = src[np.isin(src, fit)]
n = int(round(0.01 * len(fit))); pick = np.random.default_rng([9001, 1]).choice(src, n, replace=n > len(src)); P = X[te]
A = np.concatenate([X[fit], X[pick]]); t = np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)]); del X; h = lambda a: hashlib.md5(np.ascontiguousarray(a).tobytes()).hexdigest()[:12]
print("raw", h(A), "pick", h(pick)); Z, st = oa.prep(A); print("log1p raw digits", h(np.log1p(np.abs(A[:200000]))), "mean", h(st[0]), "std", h(st[1]), "Z float32", h(Z), flush=True)
if fit_it:
    del A; from sklearn.ensemble import RandomForestClassifier
    m = RandomForestClassifier(100, random_state=9001, n_jobs=3).fit(Z, t); Q = oa.prep(P, st)[0]
    print("accepted at 0.5, five predictions:", [int((m.predict_proba(Q)[:, 1] <= 0.5).sum()) for _ in range(5)], "stored 17483, PC 17453")
