"""Do the single-packet flows with a TTL above 0 have reply packets? usage: replies.py PROJECT WORKTREE"""
import glob, sys, numpy as np, pyarrow.parquet as pq
C = ["IN_PKTS", "OUT_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL"]
def show(name, k, o, z, m, p):
    for n, t in ((6, "TCP"), (17, "UDP")):
        a = (k == 1) & (p == n); r = o > 0; nz = (z != 0) | (m != 0); same = z == m
        print(f"{name} {t} | no reply: {int((a & ~r & nz).sum())} of {int((a & ~r).sum())} nonzero | with reply: {int((a & r & nz).sum())} of {int((a & r).sum())} nonzero | nonzero with min equal to max {int((a & nz & same).sum())} | commonest nonzero max", [(int(v), int(c)) for v, c in sorted(zip(*np.unique(m[a & nz], return_counts=True)), key=lambda x: -x[1])[:4]], "| reply packets in nonzero", [(int(v), int(c)) for v, c in sorted(zip(*np.unique(o[a & nz], return_counts=True)), key=lambda x: -x[1])[:3]], "| in zero with reply", [(int(v), int(c)) for v, c in sorted(zip(*np.unique(o[a & r & ~nz], return_counts=True)), key=lambda x: -x[1])[:3]])
for f in sorted(glob.glob(sys.argv[1] + "/data/processed/netflow/native__NF-*-v2.parquet")): t = pq.read_table(f, columns=C); show(f.split("__")[-1][:-8], *(t[c].to_numpy() for c in C))
for n in ("unsw_one_copy.npz", "cic_nprobe.npz"): a = np.load(sys.argv[2] + "/results/recorded/confirm/" + n); c = [str(x) for x in a["cols"]]; X = a["X"]; show("OURS " + n[:-4], *(X[:, c.index(v)] for v in C)); del X
