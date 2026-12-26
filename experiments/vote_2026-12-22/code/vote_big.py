"""PREREG_VOTE_BIG.md. No training, reads saved scores only."""
import pathlib, numpy as np
R = pathlib.Path(__file__).resolve().parents[2]; TH = (0, .05, .1, .2, .3, .5)
def L(d, c, m, s): return dict(np.load(R/d/f"{c}__{m}__{s}.npz"))
def pair(d, f, p, m, s):
    a, b = L(d, f, m, s), L(d, p, m, s); assert all(a[k].shape == b[k].shape for k in set(a) & set(b) if k[:2] in ("s_", "te", "va")); return a, b
if __name__ == "__main__":
    d = "bigedit_2026-12-22/out/scores"; S = (5521, 3989, 8191); print("keys", list(L(d, "big_all", "T2", 5521)))
    for e in ("T2", "A2"):
        w = {}
        for t in TH:
            o = []
            for s in S:
                P = {m: pair(d, "big_all", "big_list", m, s) for m in ("twin", "none", e)}; q = "s_"+e
                acc = lambda m, i=None: float(((np.maximum(*[x[q] for x in P[m]]) if i is None else P[m][i][q]) <= t).mean())
                o.append((acc(e)-max(acc("twin"), acc("none")), acc(e, 0)-max(acc("twin", 0), acc("none", 0)), acc(e, 1)-max(acc("twin", 1), acc("none", 1))))
            w[t] = [x[0] for x in o]; print(e, t, "vote", [round(x[0], 4) for x in o], "full", [round(x[1], 4) for x in o], "reduced", [round(x[2], 4) for x in o])
        v = "HOLDS" if all(x <= .1 for t in TH[:5] for x in w[t]) else "FAILS" if any(min(w[t]) >= .5 for t in (0, .1)) else "PARTIAL"; print(e, "VERDICT", v)
    print("\nB equal budget")
    F = "falarm_2026-12-22/out/scores"; G = "fair_2026-12-23/out/scores"
    for d, f, p, e in ((F, "unsw_nprobe73", "unsw_nprobe73_pruned", "c2"), (F, "unsw_nprobe73", "unsw_nprobe73_pruned", "w1"), (F, "cic_nprobe73", "cic_nprobe73_pruned", "c2"), (G, "fair_all", "fair_pruned", "c2")):
        ok = True
        for s in (5309, 3407, 9001):
            P = {m: pair(d, f, p, m, s) for m in ("twin", "none", e)}; g = lambda m, q: np.maximum(P[m][0][q], P[m][1][q])
            def cut(m): v = g(m, "val_benign"); c = np.unique(np.r_[0, v]); return next(x for x in c if (v > x).mean() <= .01)
            def cut1(z): v = z["val_benign"]; c = np.unique(np.r_[0, v]); return next(x for x in c if (v > x).mean() <= .01)
            q = "s_"+e; a = lambda m: float((g(m, q) <= cut(m)).mean()); add = a(e)-max(a("twin"), a("none")); c0 = P["twin"][0]; k0 = cut1(c0)
            loss = float((g(e, "test_attack") <= cut(e)).mean()-(c0["test_attack"] <= k0).mean()); fa = float((g(e, "test_benign") > cut(e)).mean()); f0 = float((c0["test_benign"] > k0).mean())
            u = P[e][0]; ku = cut1(u); ua = float((u[q] <= ku).mean()); ok &= add <= .1 and loss <= .02 and fa-f0 <= .02
            print(f, e, s, "cut", round(float(cut(e)), 4), "added", round(add, 4), "loss", round(loss, 4), "test fa", round(fa, 5), "full clean fa", round(f0, 5), "| undefended cut", round(float(ku), 4), "accepts", round(ua, 4))
        print("  ->", "PASS" if ok else "FAIL")
