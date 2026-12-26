"""CIC-IDS-2017 hop table: training rows (day 1) from the hop-0 table, test rows (day 2) from a table recorded with every attacker TTL lowered by k
(cic_wide.py with HOP=k). Rows must match one to one: same labels, start times, sides and carriers, which the asserts check.
usage: cic_hop_splice.py HOP0.npz HOPK.npz OUT.npz"""
import os, sys, numpy as np
a, b, out = np.load(sys.argv[1], allow_pickle=True), np.load(sys.argv[2], allow_pickle=True), sys.argv[3]
for k in ("y", "names", "cols", "time", "day", "carrier"): assert np.array_equal(a[k], b[k]), k
te = a["day"] == 2; X = np.where(te[:, None], b["X"], a["X"]); E = np.where(te[:, None], b["E_c2"], a["E_c2"]); cols = list(a["cols"])
for nm, M0, M in (("X", a["X"], X), ("E_c2", a["E_c2"], E)):
    d = ~np.isclose(M0, M, equal_nan=True); assert not d[~te].any()
    print(nm, "test rows changed", int(d.any(1).sum()), {cols[j]: int(d[:, j].sum()) for j in np.flatnonzero(d.any(0))})
tmp = out + ".tmp.npz"; np.savez(tmp, X=X, E_c2=E, **{k: a[k] for k in ("y", "names", "cols", "time", "day", "carrier")}); os.replace(tmp, out); print("wrote", out)
