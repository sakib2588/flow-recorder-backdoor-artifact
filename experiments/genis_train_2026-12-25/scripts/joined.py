"""After the verdict: do the nProbe records that the packet-1 edit changes hold more than one connection? Counts, for every nProbe record started by an attacker, how many go-flows flows with a client SYN of the same addresses and ports start inside it. usage: joined.py CODE OUT CAPTURE..."""
import sys, collections, numpy as np, pandas as pd; sys.path.insert(0, sys.argv[1]); out = sys.argv[2]
sys.argv = ["x", sys.argv[1], ".", ".", ".", out] + sys.argv[3:]; import build as b
f = lambda v: np.array([int(float(u)) for u in v])
for c in sys.argv[6:]:
    L = lambda v: (lambda z: b.canon({k: z[k] for k in z.files}, b.TT))(np.load(f"{out}/{c}.{v}.npz")); q, e = L("plain"), L("p1"); a = np.isin(q["IPV4_SRC_ADDR"].astype(str), b.ATT) & (np.asarray(q["IN_PKTS"], float) >= 2); ch = np.any([np.asarray(q[k]) != np.asarray(e[k]) for k in b.TT], axis=0)
    g = pd.read_pickle(f"{out}/{c}.plain.pkl"); st = collections.defaultdict(list)
    for s, d, x, y, t in zip(g.sourceIPAddress.astype(str), g.destinationIPAddress.astype(str), f(g.sourceTransportPort), f(g.destinationTransportPort), g.flowStartMilliseconds.astype(float)): st[s, d, x, y].append(t)
    n = np.array([sum(lo - 2 <= t <= hi + 2 for t in st.get((s, d, x, y), ())) if k else 0 for s, d, x, y, lo, hi, k in zip(q["IPV4_SRC_ADDR"].astype(str), q["IPV4_DST_ADDR"].astype(str), f(q["L4_SRC_PORT"]), f(q["L4_DST_PORT"]), np.asarray(q["FLOW_START_MILLISECONDS"], float), np.asarray(q["FLOW_END_MILLISECONDS"], float), a)])
    r = lambda w: dict(sorted(collections.Counter(np.minimum(n[w], 3).tolist()).items())); print(c, "| changed", int((a & ch).sum()), "connections inside (3 = 3 or more)", r(a & ch), "| unchanged", int((a & ~ch).sum()), r(a & ~ch), flush=True)
