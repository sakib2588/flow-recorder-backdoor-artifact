"""Flows with one client packet whose two TTL fields are 0: public NetFlow v2 samples, our nProbe tables, our go-flows table. usage: recount.py PROJECT WORKTREE OUT.json"""
import glob, json, sys, numpy as np, pyarrow.parquet as pq
OUT = {}
def line(name, k, z, m, p=None):
    one, two = k == 1, k >= 2; both = (z == 0) & (m == 0); s = f"{name} | flows {len(k)} | one client packet {int(one.sum())}, both TTL fields 0 {int((one & both).sum())} ({100 * (one & both).sum() / one.sum():.2f} percent) | two or more {int(two.sum())}, a TTL field 0 {int((two & ((z == 0) | (m == 0))).sum())}"
    if p is not None: s += " | one packet, by protocol: " + ", ".join(f"{t} {int((one & (p == n) & both).sum())} of {int((one & (p == n)).sum())}" for n, t in ((6, "TCP"), (17, "UDP"), (1, "ICMP")))
    OUT[name] = dict(flows=len(k), one=int(one.sum()), zero=int((one & both).sum()), more=int(two.sum()), more_zero=int((two & ((z == 0) | (m == 0))).sum()), **({t: [int((one & (p == n) & both).sum()), int((one & (p == n)).sum())] for n, t in ((6, "TCP"), (17, "UDP"))} if p is not None else {}))
    print(s)
for f in sorted(glob.glob(sys.argv[1] + "/data/processed/netflow/native__NF-*-v2.parquet")):
    t = pq.read_table(f, columns=["IN_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL"]); line("PUBLIC " + f.split("__")[-1][:-8], *(t[c].to_numpy() for c in ("IN_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL")))
for n, c3 in (("unsw_one_copy.npz", ("IN_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL")), ("cic_nprobe.npz", ("IN_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL")), ("unsw_goflows.npz", ("apply(packetTotalCount,forward)", "apply(min(ipTTL),forward)", "apply(max(ipTTL),forward)", "protocolIdentifier"))):
    a = np.load(sys.argv[2] + "/results/recorded/confirm/" + n); c = [str(x) for x in a["cols"]]; X = a["X"]; line("OURS " + n, *(X[:, c.index(v)] for v in c3)); del X
json.dump(OUT, open(sys.argv[3], "w"), indent=1)
