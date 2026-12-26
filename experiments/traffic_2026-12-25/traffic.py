"""Block bootstrap of the typed-minus-edited gap. Rules: RULES_TRAFFIC.md. usage: traffic.py SCORES_DIR TABLES_DIR"""
import sys, json, numpy as np
SEEDS = (3407, 5309, 9001); TABS = ("unsw_one_copy", "cic_nprobe", "unsw_goflows", "cic_goflows"); B = 5000; MINCLS = 100

def boot(d, cls, blk, B=B, seed=20261225):
    """d: per-flow gap in {-1,0,1}. Returns pooled and class-mean point values and B draws of each."""
    ub, bi = np.unique(blk, return_inverse=True); uc, ci, n = np.unique(cls, return_inverse=True, return_counts=True); big = np.flatnonzero(n >= MINCLS)
    S = np.zeros((len(ub), len(uc))); N = np.zeros_like(S); np.add.at(S, (bi, ci), d); np.add.at(N, (bi, ci), 1)
    def stat(s, m):
        with np.errstate(invalid="ignore", divide="ignore"): r = s[..., big] / m[..., big]
        return s.sum(-1) / m.sum(-1), np.nanmean(r, axis=-1)
    W = np.random.default_rng(seed).multinomial(len(ub), np.full(len(ub), 1 / len(ub)), size=B).astype(float)
    return stat(S.sum(0), N.sum(0)), stat(W @ S, W @ N), len(ub), {str(uc[k]): (int(n[k]), int((N[:, k] > 0).sum()), float(S[:, k].sum() / n[k])) for k in big}

def join(tdir, tab):
    z = np.load(f"{tdir}/{tab}.npz", allow_pickle=True); names = [str(x) for x in z["names"]]; y = z["y"]; cols = list(z["cols"])
    can = z["X"][:, cols.index("apply(packetTotalCount,forward)" if "ttl" in z.files else "IN_PKTS")] >= 2
    if "only_attacker" in z.files: can &= z["attacker_starts"]
    s = (z["day"] == 2) & (y != names.index("Benign")) & can; return np.array(names)[y[s]], z["time"][s].astype(float) / 1000  # tables store milliseconds

def main():
    sd, td = sys.argv[1:3]; out = []
    for tab in TABS:
        cls, t = join(td, tab); assert 1e9 < t.min() < 2e9, ("time is not in seconds", t.min())
        for s in SEEDS:
            z = np.load(f"{sd}/{tab}_{s}_typed.npz"); assert len(z["cls"]) == len(cls) and (z["cls"] == cls.astype(z["cls"].dtype)).all(), ("join", tab, s)
            for rule, lim in (("half", 0.5), ("strict", float(np.quantile(z["val"], 0.99, method="higher")))):
                d = (z["typed"] <= lim).astype(float) - (z["p1"] <= lim); r = dict(tab=tab, seed=s, rule=rule)
                for mins in (5, 30):
                    (p, c), (bp, bc), nb, per = boot(d, cls, (t // (60 * mins)).astype(int)); q = lambda x: [round(float(v), 4) for v in np.percentile(x, (2.5, 97.5))]
                    r.update({f"pooled{mins}": q(bp), f"mean{mins}": q(bc), f"blocks{mins}": nb}); r.update(pooled=round(float(p), 4), mean=round(float(c), 4), per=per) if mins == 5 else None
                out.append(r); print(tab, s, rule, "| pooled", r["pooled"], r["pooled5"], r["pooled30"], "| class mean", r["mean"], r["mean5"], r["mean30"], "| blocks", r["blocks5"], r["blocks30"])
        for rule in ("half", "strict"):
            R = [r for r in out if r["tab"] == tab and r["rule"] == rule]
            for m in ("pooled", "mean"):
                if "goflows" in tab: w = "AGREE" if all(max(map(abs, r[m + "5"])) <= .05 for r in R) else "DISAGREE"
                else: w = "STANDS" if (all(r[m + "5"][0] >= .5 for r in R) if rule == "half" else all(r[m + "5"][0] > .05 for r in R)) else "DOES NOT STAND"
                print("WORD", tab, rule, m, w)
    json.dump(out, open("traffic.json", "w"), indent=1)
if __name__ == "__main__": main()
