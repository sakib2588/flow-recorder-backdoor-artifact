"""Guard, then the words of RULES_SCORES.md. usage: judge_scores.py DIR CONFIRM_DIR"""
import json, sys, numpy as np
SEEDS = (3407, 5309, 9001); V = ("plain", "typed", "p1")
sources = lambda cd: {"unsw_one_copy": cd + "/unsw_one_copy_c1.jsonl", "cic_nprobe": cd + "/r9_blk/pc/cic_nprobe_c1.jsonl", "unsw_goflows": cd + "/unsw_goflows_c1.jsonl", "cic_goflows": cd + "/r9_blk/pc/cic_goflows_c1.jsonl"}

def auc(a, b):
    b = np.sort(b); lo, hi = np.searchsorted(b, a, "left"), np.searchsorted(b, a, "right"); return float((lo + hi).sum() / (2.0 * len(a) * len(b)))
def at_budget(b, q): u = np.sort(b)[::-1]; return float(u[int(q * len(b))])           # score > limit raises an alarm: at most q of the benign flows do

def main():
    d, cd = sys.argv[1:3]
    for tab, src in sources(cd).items():
        rows = {(r["seed"], r["poison"], r["rule"]): r for r in map(json.loads, open(src)) if r["model"] == "rf" and str(r["rate"]) in ("0.0", "0.01")}
        S = {(s, k): dict(np.load(f"{d}/{tab}_{s}_{k}.npz")) for s in SEEDS for k in ("twin", "none", "typed")}; bad = 0; worst = {}
        for (s, k), z in S.items():
            for rule, lim in (("half", 0.5), ("1pc", float(np.quantile(z["val"], 0.99, method="higher")))):
                r = rows[s, k, rule]
                for v in V:
                    have = int((z[v] <= lim).sum()); want = r["accepted_all"][v] * len(z[v]); tol = 2 if k != "none" else max(2, int((z[v] == 0.5).sum())) if rule == "half" else 2
                    diff = abs(have - want); worst[k, rule] = max(worst.get((k, rule), 0), diff)
                    if diff > tol + 1e-6: bad += 1; print("  GUARD", tab, s, k, rule, v, "now", have, "stored", round(want, 1), "tolerance", tol)
        print(f"\n== {tab}: guard {'FAILED' if bad else 'passed'}, largest differences", {f"{a}/{b}": round(x, 1) for (a, b), x in worst.items()})
        if bad: continue
        gap = []
        for s in SEEDS:
            A = {k: {v: auc(S[s, k][v], S[s, k]["benign"]) for v in V} for k in ("twin", "none", "typed")}; gap.append(A["typed"]["p1"] - A["typed"]["typed"])
            print(s, "AUC typed-poison model", {v: round(x, 4) for v, x in A["typed"].items()}, "gap", round(gap[-1], 4), "| clean", {v: round(x, 4) for v, x in A["twin"].items()}, "| noise", {v: round(x, 4) for v, x in A["none"].items()})
            z = S[s, "typed"]; print("     accepted at benign test budgets", {q: tuple(round(float((z[v] <= at_budget(z["benign"], q)).mean()), 4) for v in ("typed", "p1")) for q in (1e-4, 1e-3, 1e-2, 5e-2)}, "zero benign", round(float((z["benign"] == 0).mean()), 4))
        if "goflows" in tab: print("WORD:", "BEHAVES AS SAID" if max(map(abs, gap)) <= 0.05 else "DOES NOT BEHAVE AS SAID")
        else: print("WORD:", "GAP HOLDS WITHOUT A THRESHOLD" if min(gap) >= 0.05 else "GAP DEPENDS ON THE THRESHOLD")
if __name__ == "__main__": main()
