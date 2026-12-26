import pathlib, sys, numpy as np
R = pathlib.Path(__file__).resolve().parents[2]; sys.path.insert(0, str(R/"falarm_2026-12-22/code")); import save_scores as S
D = R/"falarm_2026-12-22/out/scores"; cell = "cic_nprobe73"; f, _, _, kind, _, _ = S.CELLS[cell]; print(S.CELLS[cell])
z = np.load(S.CF/f); X, y, day, cols = z["X"], z["y"], z["day"], [str(c) for c in z["cols"]]; att = y != [str(n) for n in z["names"]].index("Benign"); print(z.files)
LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS"))]; fit, val = S.split(day, z["time"], kind)
_, st = S.prep(X[fit], LIN); E = z["E_c2"]; car = z["carrier"]
ta = np.flatnonzero((day == 2) & att & car & (E != X).any(1)); n = len(np.load(D/f"{cell}__c2__5309.npz")["s_c2"]); print("scored rows", len(ta), "saved scores", n); assert len(ta) == n
rng = np.random.default_rng(0); part, parts = int(sys.argv[1]), int(sys.argv[2]); O = R/"reach_2026-12-23/out_cic"; O.mkdir(exist_ok=True)
A, B = (S.prep(X[r], LIN, st)[0].astype(np.float32) for r in (ta[part::parts], fit[att[fit]])); B = np.unique(B, axis=0)
A /= np.maximum(np.linalg.norm(A, axis=1, keepdims=True), 1e-9); B /= np.maximum(np.linalg.norm(B, axis=1, keepdims=True), 1e-9)
m = np.concatenate([(A[i:i + 1000] @ B.T).max(1) for i in range(0, len(A), 1000)]); np.save(O/f"cos_{part}_{parts}.npy", m); print("part", part, len(m), "training attacks, distinct", len(B), "below 0.999", int((m < .999).sum()))
