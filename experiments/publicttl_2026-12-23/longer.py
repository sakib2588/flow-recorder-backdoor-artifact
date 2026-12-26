"""Added after AI reviewer's review, no rule: is the TTL filled once the client sends a second packet? TCP flows without a reply and with one. usage: longer.py PROJECT WORKTREE"""
import glob, sys, numpy as np, pyarrow.parquet as pq
T = {}
def show(name, k, o, p, lo, hi):
    out = []
    for r, g in (("no reply", o == 0), ("reply", o > 0)):
        for t, m in (("1", k == 1), ("2", k == 2), ("3", k == 3), ("4+", k >= 4)):
            a = g & m & (p == 6); z = int((a & (lo == 0)).sum()); y = int((a & (hi == 0)).sum()); out.append(f"{r} {t}: min zero {z}, max zero {y} of {int(a.sum())}"); u = T.setdefault((name.startswith("public"), r, t), [0, 0, 0]); u[0] += z; u[1] += y; u[2] += int(a.sum())
    print(name, "|", " | ".join(out))
C = ["IN_PKTS", "OUT_PKTS", "PROTOCOL", "MIN_TTL", "MAX_TTL"]
for f in sorted(glob.glob(sys.argv[1] + "/data/processed/netflow/native__NF-*-v2.parquet")): t = pq.read_table(f, columns=C); show("public " + f.split("__")[-1][:-8], *(t[c].to_numpy() for c in C))
for n in ("unsw_one_copy", "cic_nprobe"): a = np.load(f"{sys.argv[2]}/results/recorded/confirm/{n}.npz"); L = [str(c) for c in a["cols"]]; X = a["X"]; show("our " + n, *(X[:, L.index(c)] for c in C)); del X
