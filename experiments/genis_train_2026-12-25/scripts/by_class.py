"""After the verdict: which test records change under the packet-1 edit, by attack. Counting only."""
import numpy as np
for rec in ("nprobe", "goflows"):
    z = np.load(f"out/genis_{rec}.npz"); X, T, cols, names = z["X"], z["T"], list(z["cols"]), list(z["names"]); gf = "ttl" in z.files; i = [cols.index(c) for c in (z["ttl"] if gf else ["MIN_TTL", "MAX_TTL"])]; k = len(i); pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]
    te = (z["day"] == 2) & (z["y"] != names.index("Benign")) & (pk >= 2) & z["attacker_starts"]; c1 = (T[:, :k] != X[:, i]).any(1); c2 = (T[:, k:] != X[:, i]).any(1)
    print(rec, "all", te.sum(), "p1", c1[te].sum(), "p2", c2[te].sum())
    for j, n in enumerate(names):
        w = te & (z["y"] == j)
        if w.any(): print(f"  {n}: test {w.sum()}, p1 changes {c1[w].sum()} ({c1[w].mean():.4f}), p2 changes {c2[w].sum()} ({c2[w].mean():.4f}), client packets median {np.median(pk[w]):.0f}", "TTL 64 share", round(float((X[w][:, i[0]] == 64).mean()), 4))
    b = z["y"] == names.index("Benign"); print("  normal rows with a client TTL of 65:", int((X[b][:, i[:2]] == 65).any(1).sum()), "attack rows:", int((X[~b][:, i[:2]] == 65).any(1).sum()))
