import pathlib, sys
import numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "falarm_2026-12-22/code")); import save_scores as S
D = pathlib.Path(sys.argv[1]); z = np.load(S.CF / "cic_wide_nprobe.npz"); y, day, tm = z["y"], z["day"], z["time"]; names = [str(n) for n in z["names"]]
cls = np.array(names)[y] if y.dtype.kind in "iu" else y.astype(str); att = cls != "Benign"; fit, _ = S.split(day, tm, "blocks5"); c = cls[(day == 2) & att]; ok = True; big = []
for n in sorted(set(c)):
    k = int((c == n).sum()); print(f"{n:28s} fit {int((cls[fit] == n).sum()):7d} test {k:7d}"); big += [n] if k >= 1000 and n != "PortScan" else []
for t in (0., .1, .5):
    for s in (5309, 3407, 9001):
        F, w, p = (np.load(D / f"{f}__{m}__{s}.npz")["test_attack"] for f, m in (("cic_nprobe73", "twin"), ("cic_nprobe73_pruned", "twin"), ("cic_nprobe73_pruned", "c2"))); assert len(F) == len(c)
        r = lambda q, m: float((q[m] > t).mean()); line = []
        for n, m in [("ALL", c != ""), ("without PortScan", c != "PortScan"), ("PortScan", c == "PortScan")] + [(n, c == n) for n in big]:
            loss = max(r(F, m) - r(w, m), r(F, m) - r(p, m)); line.append(f"{n} {r(F, m):.4f} loss {loss:+.4f}")
            if n not in ("ALL", "PortScan") and loss > .02: ok = False
        print(f"thr {t} seed {s} | " + " | ".join(line), flush=True)
print("E1", "PASS" if ok else "FAIL")
