"""T2 judge, rules in PREREG_T2.md. usage: judge_t2.py SCORES_DIR"""
import collections, pathlib, sys, numpy as np
D = pathlib.Path(sys.argv[1]); SEEDS = (5309, 3407, 9001); TH = (0.0, .05, .1, .2, .3, .5)
CLAIMS = [("implants", c, e, None) for c, e in (("unsw_goflows", "t1"), ("cic_goflows", "p1"), ("unsw_nprobe46", "p2"), ("cic_nprobe46", "p2"), ("unsw_nprobe73", "c2"), ("unsw_nprobe73", "w1"), ("cic_nprobe73", "c2"))] + \
         [("no effect", c, "p1", None) for c in ("unsw_nprobe46", "cic_nprobe46")] + \
         [("removed", c, e, None) for c, e in (("unsw_nprobe73_pruned", "c2"), ("unsw_nprobe73_pruned", "w1"), ("cic_nprobe73_pruned", "c2"))] + \
         [("hop removes", "unsw_goflows", "t1", "1"), ("hop removes", "cic_goflows", "p1", "1"), ("hop weakens", "unsw_nprobe73", "c2", "1"), ("hop weakens", "unsw_nprobe73", "w1", "1")]
Z = {}


def L(c, p, s):
    if (c, p, s) not in Z: Z[c, p, s] = dict(np.load(D / f"{c}__{p}__{s}.npz"))
    return Z[c, p, s]


def cell(c, e, s, t, hop=None):
    v = f"s_{e}" + (f"@{hop}" if hop else ""); m, tw, no = L(c, e, s), L(c, "twin", s), L(c, "none", s); a = lambda q: float((q <= t).mean())
    # a pruned model is judged against the clean FULL model, as in the paper
    ref = L(c.replace("_pruned", ""), "twin", s); rec = lambda q: float((q["test_attack"] > t).mean()); fa = lambda q: float((q["test_benign"] > t).mean())
    ok = rec(ref) >= .70 and rec(ref) - rec(m) <= .02 and fa(m) - fa(ref) <= .02
    return dict(added=a(m[v]) - max(a(tw[v]), a(no[v])), raw=a(m[v]), gate=ok, fa=fa(m), twin_recall=rec(ref), loss=rec(ref) - rec(m))


def word(h):
    if all(h): return "GENERAL"
    if all(h[1:4]): return "BOUNDED"
    if h[0] and not (h[1] and h[2]): return "ARTIFACT of the zero threshold"
    return "OTHER, holds at " + (", ".join(str(t) for t, x in zip(TH, h) if x) or "none")


def main():
    for kind, c, e, hop in CLAIMS:
        H = []; print(f"\n{kind}: {c} {e}" + (f" at {hop} hop" if hop else ""))
        for t in TH:
            R = [cell(c, e, s, t, hop) for s in SEEDS]; b = [cell(c, e, s, t) for s in SEEDS]; A = [r["added"] for r in R]
            g = all(r["gate"] for r in R)
            h = {"implants": min(A) >= .5, "no effect": max(A) <= .1, "removed": max(A) <= .1, "hop removes": max(A) <= .1 and min(x["added"] for x in b) >= .5, "hop weakens": all(x["added"] - y > .1 for x, y in zip(b, A))}[kind]
            H.append(h and g); print(f"  thr {t:<4} {'holds' if h and g else 'GATE' if h else 'fails'}  added " + " ".join(f"{a:+.3f}" for a in A) + "  raw " + " ".join(f"{r['raw']:.3f}" for r in R) +
                                     f"  gate {sum(r['gate'] for r in R)}/3  false alarms {min(r['fa'] for r in R):.5f} to {max(r['fa'] for r in R):.5f}  recall loss {max(r['loss'] for r in R):+.3f}")
        print("  ->", word(H))
    for e in ("t2", "w2"):
        H = []; print(f"\ninputs per split: {e}")
        for t in TH:
            V = [[cell(f"unsw_inputs{k}", e, s, t) for k in (2, 8, 16, 33)] for s in SEEDS]; h = all(all(b["added"] > a["added"] for a, b in zip(v, v[1:])) for v in V); g = all(x["gate"] for v in V for x in v)
            H.append(h and g); print(f"  thr {t:<4} {'holds' if h and g else 'GATE' if h else 'fails'}  " + " | ".join(" ".join(f"{x['added']:+.3f}" for x in v) for v in V))
        print("  ->", word(H))


if __name__ == "__main__": main()
