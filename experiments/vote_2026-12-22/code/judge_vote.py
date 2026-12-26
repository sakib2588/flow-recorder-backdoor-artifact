"""Second-opinion vote from the T2 scores, rules in PREREG_VOTE.md. usage: judge_vote.py SCORES_DIR"""
import pathlib, sys
import numpy as np
D = pathlib.Path(sys.argv[1]); SEEDS, TH = (5309, 3407, 9001), (0.0, .05, .1, .2, .3, .5)
UNITS = [("unsw_nprobe73", "c2"), ("unsw_nprobe73", "w1"), ("cic_nprobe73", "c2")]; load = lambda c, m, s: np.load(D / f"{c}__{m}__{s}.npz")


def cell(get, c, e, s, t):
    k = f"s_{e}"; F = {m: get(c, m, s) for m in ("twin", "none", e)}; B = {m: get(c + "_pruned", m, s) for m in ("twin", "none", e)}
    for m in F:                                                              # the same test rows in the same order, and the edit must not move the blind score
        for q in (k, "s_plain", "test_attack", "test_benign"): assert len(F[m][q]) == len(B[m][q]), (m, q)
        assert np.array_equal(B[m][k], B[m]["s_plain"]), "the blind forest sees the edit"
    out = {}
    for name, S in (("full", lambda m, q: F[m][q]), ("blind", lambda m, q: B[m][q]), ("vote", lambda m, q: np.maximum(F[m][q], B[m][q]))):
        acc = lambda m: float((S(m, k) <= t).mean()); rec = lambda x: float((x > t).mean()); fa = lambda m: float((S(m, "test_benign") > t).mean())
        r0, f0 = rec(F["twin"]["test_attack"]), float((F["twin"]["test_benign"] > t).mean()); ru = rec(F[e]["test_attack"])
        a, r, f = acc(e) - max(acc("twin"), acc("none")), rec(S(e, "test_attack")), fa(e)
        out[name] = dict(added=a, raw=acc(e), recall=r, fa=f, ok=a <= .1 and r0 - r <= .02 and f - f0 <= .02, ok2=a <= .1 and ru - r <= .02 and f - f0 <= .02, clean_recall=r0, clean_fa=f0, clean_vote_fa=fa("twin"))
    return out


def main(get=load):
    n = {k: 0 for k in ("full", "blind", "vote")}; mid = True
    for c, e in UNITS:
        print(f"\n{c} {e}")
        for t in TH:
            R = [cell(get, c, e, s, t) for s in SEEDS]
            for k in n:
                ok = all(r[k]["ok"] for r in R); n[k] += ok; mid &= ok or k != "vote" or t in (0.0, .5); f = lambda q, w="+.3f": " ".join(format(r[k][q], w) for r in R)
                print(f"  thr {t:<4} {k:5s} {'pass' if ok else 'FAIL'} ({'pass' if all(r[k]['ok2'] for r in R) else 'FAIL'} against undefended)  added {f('added')}  accepted {f('raw', '.3f')}  recall {f('recall', '.4f')}  false alarms {f('fa', '.5f')}")
    v = "STRONG" if n["vote"] == 18 else "USEFUL" if mid and n["vote"] > n["blind"] else "NOT SUPPORTED"; print("\ncells passed of 18:", n, "\nVERDICT", v); return v


if __name__ == "__main__": main()
