import pathlib, sys
import numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "falarm_2026-12-22/code")); import save_scores as S
D = pathlib.Path(sys.argv[1]); ok = True
for cell, edits in (("unsw_goflows", ["t1"]), ("unsw_nprobe73", ["c2", "w1"])):
    f, _, _, kind, _, _ = S.CELLS[cell]; z = np.load(S.CF / f); X, y, day, cols = z["X"], z["y"], z["day"], [str(c) for c in z["cols"]]; att = y != [str(n) for n in z["names"]].index("Benign"); car = z["carrier"]
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; fit, _ = S.split(day, z["time"], kind); _, st = S.prep(X[fit], LIN)
    ta = np.flatnonzero((day == 2) & att & car); A, B = (S.prep(X[r], LIN, st)[0] for r in (ta, fit[att[fit]])); nA, nB = (np.maximum(np.linalg.norm(q, axis=1, keepdims=True), 1e-9) for q in (A, B)); A, B = A / nA, B / nB
    m = np.concatenate([(A[i:i + 2000] @ B.T).max(1) for i in range(0, len(A), 2000)]); far = m < .999; print(cell, "scored test attacks", len(ta), "training attacks", len(B), "below 0.999:", int(far.sum()), flush=True)
    for e in edits:
        for t in (.1, .5):
            for g, k in (("far", far), ("near", ~far)):
                out = []
                for s in (5309, 3407, 9001):
                    w, n, p = (np.load(D / f"{cell}__{q}__{s}.npz")[f"s_{e}"][k] for q in ("twin", "none", e)); a = lambda v: float((v <= t).mean()); out.append((a(p), a(p) - max(a(w), a(n))))
                print(f"  {e} thr {t} {g:4s} accepted " + " ".join(f"{o[0]:.3f}" for o in out) + " | added " + " ".join(f"{o[1]:+.3f}" for o in out), flush=True)
                if g == "far" and (k.sum() < 1000 or min(o[1] for o in out) < .5): ok = False
print("E3", "PASS" if ok else "FAIL")
