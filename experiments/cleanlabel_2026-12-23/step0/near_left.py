"""After the originals are removed: how close is the nearest attack carrier still in training? Plus fields moved per edit. No training."""
import os, sys, pathlib, numpy as np
from scipy.spatial import cKDTree
R = pathlib.Path(os.environ["C4_ROOT"]); z = np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); X, y, names, cols, day, can, tm = (z[k] for k in ("X", "y", "names", "cols", "day", "carrier", "time")); cols = [str(c) for c in cols]; att = y != [str(n) for n in names].index("Benign")
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; fit = o[:int(.8*len(o))]; fa = fit[att[fit]]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
for v in ("w1", "c2"): d = z["E_"+v][src] != X[src]; m = d.mean(0); print(v, "fields moved per flow, mean", round(float(d.sum(1).mean()), 2), "| moved in over 1 percent of flows:", [(cols[j], round(float(m[j]), 2)) for j in np.argsort(-m)[:12] if m[j] > .01])
lat = [j for j, c in enumerate(cols) if any(w in c for w in ("LATENCY", "DURATION", "IAT", "THROUGHPUT", "RTT"))]; use = np.array([j for j in range(len(cols)) if X[fa][:, j].std() > 0]); nt = np.array([j for j in use if j not in lat])
L = lambda Q: np.sign(Q)*np.log1p(np.abs(Q)); mu, sd = L(X[fit]).mean(0), L(X[fit]).std(0)+1e-9
for lab, u in (("all fields", use), ("without time fields", nt)):
    F = (L(X[fa][:, u])-mu[u])/sd[u]
    for s in (5309, 3407, 9001):
        p = np.random.default_rng([s, 1]).choice(src, 2050, replace=False); left = ~np.isin(fa, p); d, _ = cKDTree(F[left]).query(F[np.searchsorted(fa, p)] if (np.diff(fa) > 0).all() else (L(X[p][:, u])-mu[u])/sd[u]); print(lab, s, "poison rows with an exact attack twin left", round(float((d < 1e-9).mean()), 4), "| within 0.01", round(float((d < .01).mean()), 4), "| within 0.1", round(float((d < .1).mean()), 4), "| median", round(float(np.median(d)), 3))
