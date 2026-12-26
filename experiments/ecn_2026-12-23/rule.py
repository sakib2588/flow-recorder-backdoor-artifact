"""One-line rule: client CWR without client ECE. Stored nProbe tables, TCP flows, no training."""
import numpy as np, os
R = os.environ["C4_ROOT"] + "/results/recorded/confirm/"
for f in ("wide/edits_nprobe.npz", "cic_wide_nprobe.npz"):
    z = np.load(R + f); c = [str(x) for x in z["cols"]]; X = z["X"]; ben = np.array([str(n).lower() == "benign" for n in z["names"]])[z["y"]]; tcp = X[:, c.index("PROTOCOL")] == 6; can = z["carrier"]; day = z["day"]; k = c.index("CLIENT_TCP_FLAGS"); F = X[:, k].astype(int); E = z["E_c2"][:, k].astype(int)
    rule = lambda v: (v & 128 > 0) & (v & 64 == 0)
    for d in (1, 2):
        b = ben & tcp & (day == d); a = ~ben & can & (day == d); print(f, "day", d, "| benign flagged", int(rule(F[b]).sum()), "of", int(b.sum()), "| unedited attack carriers", int(rule(F[a]).sum()), "of", int(a.sum()), "| edited with CWR", int(rule(E[a]).sum()), "of", int(a.sum()))
    a = ~ben & can; moved = (z["E_c2"][a] != X[a]).any(1); print(f, "edited carriers whose record moved", int(moved.sum()), "of them flagged", int(rule(E[a])[moved].sum()), "| benign with client CWR", int((F[ben & tcp] & 128 > 0).sum()), "with both", int(((F[ben & tcp] & 192) == 192).sum()), "of", int((ben & tcp).sum()))
