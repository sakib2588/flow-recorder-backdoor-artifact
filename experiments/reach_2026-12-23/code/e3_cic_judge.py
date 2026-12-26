import pathlib, numpy as np
R = pathlib.Path(__file__).resolve().parents[2]; O = R/"reach_2026-12-23/out_cic"; D = R/"falarm_2026-12-22/out/scores"; P = len(list(O.glob("cos_*.npy"))); n = len(np.load(D/"cic_nprobe73__c2__5309.npz")["s_c2"]); m = np.empty(n)
for p in range(P): m[p::P] = np.load(O/f"cos_{p}_{P}.npy")
far = m < .999; ok = far.sum() >= 1000; print("scored", n, "below 0.999:", int(far.sum()))
for t in (.1, .5):
    for g, k in (("far", far), ("near", ~far)):
        o = []
        for s in (5309, 3407, 9001):
            w, q, e = (np.load(D/f"cic_nprobe73__{x}__{s}.npz")["s_c2"][k] for x in ("twin", "none", "c2")); a = lambda v: float((v <= t).mean()); o.append(a(e)-max(a(w), a(q)))
        print(t, g, [round(x, 3) for x in o]); ok &= g == "near" or min(o) >= .5
print("E3 CIC", "PASS" if ok else "FAIL")
