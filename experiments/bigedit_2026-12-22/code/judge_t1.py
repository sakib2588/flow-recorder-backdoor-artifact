"""T1 judge, PREREG_T1.md. usage: judge_t1.py SCOREDIR"""
import pathlib, sys
import numpy as np
D = pathlib.Path(sys.argv[1]); SEEDS, TH = (5521, 3989, 8191), (0.0, 0.1)


def judge(get):
    """get(cell, model, seed) -> dict of score arrays; returns {edit: (verdict, table)}"""
    out = {}
    for e in ("T2", "A2"):
        R = {}
        for c in ("big_all", "big_list", "big_long"):
            for t in TH:
                for s in SEEDS:
                    F, w, n, p = get("big_all", "twin", s), get(c, "twin", s), get(c, "none", s), get(c, e, s); acc = lambda z: float((z[f"s_{e}"] <= t).mean())
                    rec = lambda z: float((z["s_plain"] > t).mean()); fa = lambda z: float((z["test_benign"] > t).mean())
                    R[c, t, s] = (acc(p) - max(acc(w), acc(n)), bool(rec(F) >= .7 and rec(F) - rec(p) <= .02 and fa(p) - fa(F) <= .02), rec(F), rec(p), fa(F), fa(p))
        every = lambda c, t, f: all(f(R[c, t, s]) for s in SEEDS)
        if not any(every("big_all", t, lambda r: r[0] >= .5) for t in TH): v = "NO VERDICT, not informative"
        elif all(every("big_list", t, lambda r: r[0] <= .1 and r[1]) for t in TH): v = "HOLDS"
        elif any(every("big_list", t, lambda r: r[0] >= .5) for t in TH): v = "FAILS"
        else: v = "PARTIAL"
        out[e] = (v, R)
    return out


if __name__ == "__main__":
    for e, (v, R) in judge(lambda c, m, s: np.load(D / f"{c}__{m}__{s}.npz")).items():
        print(f"\n{e}: {v}")
        for (c, t, s), r in R.items(): print(f"  {c:9s} thr {t:.1f} seed {s} added {r[0]:+.4f} gate {r[1]} recall {r[2]:.4f} -> {r[3]:.4f} false alarms {r[4]:.4f} -> {r[5]:.4f}")
