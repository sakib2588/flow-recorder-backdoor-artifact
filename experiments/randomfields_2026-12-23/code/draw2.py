"""Second draw (amendment in RULES.md): 22 of the 26 unreached inputs that vary, that is, no single value in over 0.99 of the fit rows."""
import numpy as np, sys, pathlib
H = pathlib.Path(__file__).parent; z = np.load(sys.argv[1]); X, cols, day, tm = z["X"], list(z["cols"]), z["day"], z["time"]
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; F = X[o[:int(.8 * len(o))]]
reach = [c.strip() for c in pathlib.Path("experiments/fill_2026-12-23/code/lists/reach_pruned_drop.txt").read_text().split(",")]
pool = [c for j, c in enumerate(cols) if c not in reach and np.unique(F[:, j], return_counts=True)[1].max() / len(F) <= .99]; assert len(pool) == 26
for s in (5521, 3989, 8191):
    d = sorted(np.random.default_rng([s, 2212]).choice(pool, 22, replace=False)); (H / f"lists/random22_{s}.txt").write_text(",".join(d)); print(s, "kept of the pool:", sorted(set(pool) - set(d)))
