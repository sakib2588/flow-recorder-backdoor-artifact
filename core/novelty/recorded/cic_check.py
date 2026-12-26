"""Are the three recordings of one day the same apart from the edited columns? Counts rows missing from one recording and where they sit."""
import sys, numpy as np, pandas as pd, collections
d, day = sys.argv[1:3]; C = collections.Counter; z = {v: np.load(f"{d}/{day}.{v}.npz") for v in ("plain", "p1", "p2")}
K = [k for k in z["plain"].files if k not in ("MIN_TTL", "MAX_TTL")]; n = {v: len(z[v]["PROTOCOL"]) for v in z}; print(day, n)
h = {}
for v in z: q = pd.DataFrame({k: z[v][k] for k in K}); h[v] = pd.util.hash_pandas_object(q, index=False).values
for a, b in (("plain", "p1"), ("p1", "p2"), ("plain", "p2")):
    x, y = C(h[a].tolist()), C(h[b].tolist()); print(f"  only in {a}: {sum((x - y).values())}, only in {b}: {sum((y - x).values())}")
x = C(h["plain"].tolist()); miss = np.array([k not in x for k in h["p1"].tolist()])
if miss.any():
    i = np.flatnonzero(miss); t = z["p1"]["FLOW_START_MILLISECONDS"][i]; print("  rows missing from plain: position in the p1 file", i.min(), "to", i.max(), "| start times span", round((t.max() - t.min()) / 6e4, 1), "minutes | attacker share", round(float(np.char.startswith(z["p1"]["IPV4_SRC_ADDR"][i].astype(str), "172.16.0.1").mean()), 3))
