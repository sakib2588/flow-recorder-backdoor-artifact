"""Descriptive, no bar. By attack class on CIC: who can carry the CWR edit, and what the pair accepts."""
import pathlib, sys, numpy as np
R = pathlib.Path(__file__).resolve().parents[2]; sys.path.insert(0, str(R/"falarm_2026-12-22/code")); import save_scores as S
D = R/"falarm_2026-12-22/out/scores"; z = np.load(S.CF/S.CELLS["cic_nprobe73"][0]); X, y, day = z["X"], z["y"], z["day"]; N = [str(n) for n in z["names"]]; att = y != N.index("Benign")
te = np.flatnonzero((day == 2) & att); ca = np.flatnonzero((day == 2) & att & z["carrier"] & (z["E_c2"] != X).any(1)); L = lambda f, m, s: np.load(D/f"{f}__{m}__{s}.npz")
a, b = L("cic_nprobe73", "c2", 5309), L("cic_nprobe73_pruned", "c2", 5309); assert len(a["test_attack"]) == len(te) == len(b["test_attack"]) and len(a["s_c2"]) == len(ca) == len(b["s_c2"]); print("test attacks", len(te), "carriers", len(ca))
for t in (0, .1, .5):
    for k in np.unique(y[te]):
        i, j = y[te] == k, y[ca] == k
        if i.sum() < 1000: continue
        r = []
        for s in (5309, 3407, 9001):
            f, p = L("cic_nprobe73", "c2", s), L("cic_nprobe73_pruned", "c2", s); v = lambda q, w: float((np.maximum(f[q], p[q])[w] <= t).mean()) if w.any() else float("nan"); o = lambda g, q, w: float((g[q][w] <= t).mean()) if w.any() else float("nan")
            r.append([o(p, "test_attack", i), v("test_attack", i), o(f, "s_c2", j), o(p, "s_c2", j), v("s_c2", j)])
        r = np.array(r); print(t, N[k][:26].ljust(26), "flows", int(i.sum()), "carriers", int(j.sum()), "| unedited missed: reduced %.3f vote %.3f | edited accepted: full %.3f reduced %.3f vote %.3f" % tuple(r.mean(0)))
pi = N.index("PortScan")
for t in (.05, .1, .2, .3, .5):
    for s in (5309, 3407, 9001):
        f, p = L("cic_nprobe73", "c2", s)["test_attack"], L("cic_nprobe73_pruned", "c2", s)["test_attack"]; g = (p <= t) & (f > t); q = y[te] == pi; print("recovered", t, s, int(g.sum()), "port scans", round(float(q[g].mean()), 5), "scans missed by reduced", round(float((p[q] <= t).mean()), 4))
