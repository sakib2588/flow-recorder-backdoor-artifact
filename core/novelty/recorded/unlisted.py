"""Why do some flows of the attacker network match no listed event?"""
import sys, collections, numpy as np, pandas as pd
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import table_unsw as t
z = np.load(sys.argv[1]); q = pd.DataFrame({k: z[k] for k in z.files}); ev, n = t.events(sys.argv[2]); u = q[q.label == "unlisted"]; a = q[~q.label.isin(["unlisted", "several", "Benign"])]
for nme, d in (("unlisted", u), ("listed attack", a)):
    print(nme, len(d), "protocols", dict(d.PROTOCOL.astype(int).value_counts().head(8)), "| attacker starts", round(d.IPV4_SRC_ADDR.str.startswith("175.45.176.").mean(), 3), "| one packet", round((d.IN_PKTS <= 1).mean(), 3), "| no reply", round((d.OUT_PKTS == 0).mean(), 3), "| median bytes", d.IN_BYTES.median(), "| ports", dict(d.L4_DST_PORT.astype(int).value_counts().head(8)))
why = collections.Counter(); gap = []
for a_, x, b, y, p, t0, t1 in zip(u.IPV4_SRC_ADDR, u.L4_SRC_PORT.astype(int), u.IPV4_DST_ADDR, u.L4_DST_PORT.astype(int), u.PROTOCOL.astype(int), u.FLOW_START_MILLISECONDS / 1e3, u.FLOW_END_MILLISECONDS / 1e3):
    e = ev.get((a_, x, b, y))
    if not e: why["address and ports never listed"] += 1; continue
    same = [k for k in e if k[2] == p]
    if not same: why["listed only with another protocol"] += 1; continue
    why["listed, but at another time"] += 1; gap.append(min(max(k[0] - t1, t0 - k[1]) for k in same))
print(dict(why)); print("time gap in seconds, quantiles", np.round(np.percentile(gap, [1, 10, 25, 50, 75, 90, 99]), 1) if gap else None)
used = len({(r[0], r[1], r[2], r[3]) for r in zip(q.IPV4_SRC_ADDR, q.L4_SRC_PORT.astype(int), q.IPV4_DST_ADDR, q.L4_DST_PORT.astype(int))} & set(ev)); print("listed address and port groups", len(ev) // 2, "seen in the recordings (either direction)", used)
