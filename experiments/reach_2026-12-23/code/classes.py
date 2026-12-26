"""recall per CIC attack class of the clean full and pruned forests, and scored populations. usage: classes.py SCOREDIR [TABLE FULL PRUNED]"""
import pathlib, sys
import numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "falarm_2026-12-22/code")); import save_scores as S
D = pathlib.Path(sys.argv[1]); T = sys.argv[2] if len(sys.argv) > 2 else S.CF / "cic_wide_nprobe.npz"; full, cut = sys.argv[3:5] if len(sys.argv) > 4 else ("cic_nprobe73", "cic_nprobe73_pruned")
z = np.load(T); names = [str(n) for n in z["names"]]; y, d = z["y"].astype(int), z["day"]; c = y[(d == 2) & (y != names.index("Benign"))]
R = {(f, s): np.load(D / f"{f}__twin__{s}.npz")["test_attack"] for f in (full, cut) for s in (5309, 3407, 9001)}
for i, n in enumerate(names):
    if n == "Benign": continue
    m = c == i; row = [f"{n[:24]:24s} train side {int(((d == 1) & (y == i)).sum()):7d} test {int(m.sum()):7d}"]
    if m.sum() >= 1000: row += [f"thr {t} full {min(v):.3f}-{max(v):.3f} pruned {min(w):.3f}-{max(w):.3f}" for t in (0., .1, .5) for v, w in [[[float((R[f, s][m] > t).mean()) for s in (5309, 3407, 9001)] for f in (full, cut)]]]
    print(" | ".join(row))
m = c != names.index("PortScan"); print("without PortScan", {(f, t): [round(float((R[f, s][m] > t).mean()), 4) for s in (5309, 3407, 9001)] for f in (full, cut) for t in (.1, .5)})
