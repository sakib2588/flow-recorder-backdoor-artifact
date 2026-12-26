"""RULES_GRADER_RUNS parts A and C. usage: judge_a.py NEW.jsonl EDIT KIND STORED.jsonl...   KIND reach or endpoint. Guard: undefended within 0.02 of a stored run of the same seed and rule."""
import json, sys
L = lambda p: [json.loads(l) for l in open(p)]; new = L(sys.argv[1]); e = sys.argv[2]; kind = sys.argv[3]; S = (5521, 3989, 8191)
def g(R, k, s, rule): x = [r for r in R if r["kind"] == k and r["edit"] == e and r["seed"] == s and r["rule"] == rule]; return x[0] if len(x) == 1 else None
for p in sys.argv[4:]:
    o = L(p); d = [(s, r, round(g(new, "undefended", s, r)["added"] - g(o, "undefended", s, r)["added"], 4)) for s in S for r in ("1pc", "half") if g(o, "undefended", s, r)]; print("GUARD", "passed" if d and all(abs(x[2]) <= .02 for x in d) else "FAILED", len(d), "values, largest difference", max((abs(x[2]) for x in d), default=None), p.split("/")[-1])
for rule in ("1pc", "half"):
    c = [(s, g(new, "undefended", s, rule), g(new, kind, s, rule)) for s in S]
    for s, u, r in c: print(rule, s, f"undefended {u['added']:+.4f} residual {r['added']:+.4f} ratio {r['added']/u['added']:.2f}", {k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items() if k in ("accepted", "twin_accepted", "none_accepted", "twin_recall", "extra_false_alarms", "recall_loss", "gate")})
    rem = all(r["added"] <= .10 and r["added"] <= u["added"] / 4 and r["gate"] for _, u, r in c); lea = all(r["added"] >= u["added"] / 2 for _, u, r in c); print(rule, "WORD", "REMOVES" if rem else "LEAVES" if lea else "PARTLY")
