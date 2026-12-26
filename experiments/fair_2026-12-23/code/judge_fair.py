"""PREREG_E4.md. usage: judge_fair.py SCOREDIR TABLE"""
import pathlib, sys
import numpy as np
SEEDS, TH = (5309, 3407, 9001), (0., .1, .5)


def judge(get, cls):
    big = [n for n in sorted(set(cls)) if (cls == n).sum() >= 1000]; rows, ok, inf = [], True, True
    for t in TH:
        for s in SEEDS:
            F, w, n, p, q = get("fair_all", "twin", s), get("fair_pruned", "twin", s), get("fair_pruned", "none", s), get("fair_pruned", "c2", s), {m: get("fair_all", m, s) for m in ("none", "c2")}
            acc = lambda z: float((z["s_c2"] <= t).mean()); rec = lambda z, m=slice(None): float((z["test_attack"][m] > t).mean()); fa = lambda z: float((z["test_benign"] > t).mean())
            add, full = acc(p) - max(acc(w), acc(n)), acc(q["c2"]) - max(acc(F), acc(q["none"]))
            gate = [rec(F) >= .7 and rec(F) - rec(z) <= .02 + 1e-9 and fa(z) - fa(F) <= .02 + 1e-9 for z in (w, p)]; ok &= all(gate) and add <= .1 + 1e-9
            if t == .1: inf &= full >= .5
            rows.append((t, s, full, add, gate, rec(F), rec(w), rec(p), fa(F), fa(w), fa(p), {c: rec(F, cls == c) - min(rec(w, cls == c), rec(p, cls == c)) for c in big}))
    return ("NO VERDICT, not informative" if not inf else "PASS" if ok else "FAIL"), rows


if __name__ == "__main__":
    D = pathlib.Path(sys.argv[1]); z = np.load(sys.argv[2]); cls = np.array([str(n) for n in z["names"]])[z["y"].astype(int)][z["day"] == 2]; cls = cls[cls != "Benign"]
    v, R = judge(lambda c, m, s: np.load(D / f"{c}__{m}__{s}.npz"), cls)
    for t, s, full, add, g, a, b, c, d, e, f, L in R: print(f"thr {t} seed {s} added full {full:+.4f} pruned {add:+.4f} gate clean, poisoned {g} recall full {a:.4f} pruned {b:.4f} {c:.4f} false alarms {d:.4f} {e:.4f} {f:.4f} | loss " + ", ".join(f"{k} {x:+.4f}" for k, x in L.items()))
    print("E4", v)
