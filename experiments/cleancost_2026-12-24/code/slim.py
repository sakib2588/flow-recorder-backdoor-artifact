"""Slim tables for clean_cost.py: X, labels, day, time, carrier, plus the rows of the trigger-present test carriers, computed as in compare_defenses.py. usage: slim.py IN OUT EDITS PRESENT"""
import sys, numpy as np
z = np.load(sys.argv[1]); X, y, day, car = z["X"], z["y"], z["day"], z["carrier"]; att = y != list(z["names"]).index("Benign")
te = np.flatnonzero((day == 2) & att & car); n0 = len(te)
if sys.argv[4] == "1": te = te[np.any([(z[f"E_{e}"][te] != X[te]).any(1) for e in sys.argv[3].split(",")], axis=0)]
np.savez_compressed(sys.argv[2], X=X, y=y, names=z["names"], cols=z["cols"], day=day, time=z["time"], carrier=car, te_a=te); print(sys.argv[2][-12:], X.shape, "carriers", n0, "kept", len(te))
