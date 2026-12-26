"""Single-packet UDP flows in our nProbe tables with a TTL above 0: did the same addresses and ports have an earlier record shortly before? Exploratory, no rule. usage: earlier.py TABLE.npz"""
import sys, numpy as np, pandas as pd
a = np.load(sys.argv[1]); L = [str(c) for c in a["cols"]]; X = a["X"]; g = lambda c: X[:, L.index(c)]; q = pd.DataFrame(dict(key=a["key"], t=a["time"].astype(float), k=g("IN_PKTS"), o=g("OUT_PKTS"), p=g("PROTOCOL"), z=g("MAX_TTL"), d=g("FLOW_DURATION_MILLISECONDS")))
q = q[q.p == 17].sort_values(["key", "t"], kind="stable"); q["gap"] = (q.t - (q.t + q.d).groupby(q.key).shift()) / 1000
for n, m in (("TTL above 0", q.z > 0), ("TTL 0", q.z == 0)):
    for r, w in (("no reply", q.o == 0), ("reply", q.o > 0)):
        s = q[(q.k == 1) & m & w]; print(f"{n}, {r}: {len(s)} flows, earlier record of the same key {int(s.gap.notna().sum())}, it ended under 60 s before {int((s.gap < 60).sum())}, median gap {s.gap.median():.1f} s")
