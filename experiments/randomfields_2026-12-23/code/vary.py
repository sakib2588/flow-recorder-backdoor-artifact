"""Hole 2 of C1: how many dropped fields vary in the clean fit rows, for the reach list and each random list. No training."""
import numpy as np, sys, pathlib
H = pathlib.Path(__file__).parent; z = np.load(sys.argv[1]); X, cols, day, tm = z["X"], list(z["cols"]), z["day"], z["time"]
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; F = X[o[:int(.8 * len(o))]]
top = np.array([np.unique(F[:, j], return_counts=True)[1].max() / len(F) for j in range(F.shape[1])])
L = {"reach": pathlib.Path("experiments/fill_2026-12-23/code/lists/reach_pruned_drop.txt")}; L.update({f"random {s}": H / f"lists/random22_{s}.txt" for s in (5521, 3989, 8191)})
D = {k: [cols.index(c.strip()) for c in p.read_text().split(",")] for k, p in L.items()}; D["pool of 45"] = [j for j in range(len(cols)) if j not in D["reach"]]
for k, d in D.items(): print(f"{k}: {len(d)} fields, constant {int((top[d] == 1).sum())}, one value in over 0.99 of rows {int((top[d] > .99).sum())}, varying {int((top[d] <= .99).sum())}")
