"""PREREG_REACH.md on the finished T2 cells. usage: C4_ROOT=.. reach.py SCOREDIR"""
import pathlib, sys
import numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "falarm_2026-12-22/code")); import save_scores as S
D = pathlib.Path(sys.argv[1]); SEEDS = (5309, 3407, 9001); last = None; rows = []
for cell, (f, edits, hops, kind, drop, present) in S.CELLS.items():
    done = {e: [s for s in SEEDS if all((D / f"{cell}__{m}__{s}.npz").exists() for m in ("twin", "none", e))] for e in edits}
    if not any(done.values()): continue
    if last != f: z = np.load(S.CF / f); X, y, day, cols = z["X"], z["y"], z["day"], [str(c) for c in z["cols"]]; names = [str(n) for n in z["names"]]; last = f
    att = y != names.index("Benign")
    if "T" in z.files:
        J = [cols.index("MIN_TTL"), cols.index("MAX_TTL")]; car = X[:, cols.index("IN_PKTS")] >= 2; T = z["T"]
        if "only_attacker" in z.files: car &= z["attacker_starts"]
        get = lambda e, r: (T[r][:, 2 * edits.index(e):2 * edits.index(e) + 2] != X[r][:, J]).any(1)
    else:
        car = z["carrier"]; gone = set((S.CF / drop).read_text().replace(",", " ").split()) if drop else set(); keep = [j for j, c in enumerate(cols) if c not in gone]
        def get(e, r): return (z[f"E_{e}"][r][:, keep] != X[r][:, keep]).any(1)
    ta = np.flatnonzero((day == 2) & att & car)
    if present: ta = ta[(z[f"E_{edits[0]}"][ta] != X[ta]).any(1)]
    for e in edits:
        if not done[e]: continue
        r = float(get(e, ta).mean()); out = []
        for s in done[e]:
            w, n, p = (np.load(D / f"{cell}__{m}__{s}.npz") for m in ("twin", "none", e)); k = f"s_{e}"; assert len(p[k]) == len(ta), (cell, len(p[k]), len(ta)); thr = float(np.quantile(p["val_benign"], .99, method="higher"))
            a = lambda q, t, v=k: float((q[v] <= t).mean()); hop = [a(p, .5, f"{k}@{h}") if f"{k}@{h}" in p.files else np.nan for h in (1, 4)]
            out.append((a(p, .5), r + (1 - r) * a(n, .5), a(p, .1), r + (1 - r) * a(n, .1), a(p, thr), a(w, .5), *hop))
        m = np.mean(out, 0); rows.append((cell, e, len(done[e]), r, *m)); print(f"{cell:22s} {e} seeds {len(done[e])} reach {r:.4f} | cut 0.5 seen {m[0]:.4f} predicted {m[1]:.4f} error {m[0]-m[1]:+.4f} | cut 0.1 seen {m[2]:.4f} predicted {m[3]:.4f} | strict {m[4]:.4f} | clean at 0.5 {m[5]:.4f} | hops 1, 4: {m[6]:.3f} {m[7]:.3f}", flush=True)
E = np.array([abs(r[4] - r[5]) for r in rows]); mid = np.array([.1 < r[3] < .9 for r in rows])
print(f"cells {len(E)} mean error {E.mean():.4f} largest {E.max():.4f} ->", "HOLDS" if E.mean() <= .05 and E.max() <= .10 else "FAILS")
print(f"middle reach: {mid.sum()} cells", f"mean {E[mid].mean():.4f} largest {E[mid].max():.4f}" if mid.any() else "none, only the two ends were tested")
