"""RULES_GRADER_RUNS part B. usage: judge_b.py NEW.jsonl STORED.jsonl"""
import json, sys
L = lambda p: [r for r in map(json.loads, open(p)) if r["model"] == "rf"]; new, old = L(sys.argv[1]), L(sys.argv[2]); S = (5309, 3407, 9001)
def g(R, s, k, rate, rule): x = [r for r in R if (r["seed"], r["poison"], r["rate"], r["rule"]) == (s, k, rate, rule)]; assert len({(r["recall"], r["false_alarms"]) for r in x}) == 1, (s, k, rate, rule, len(x)); return x[0]
bad = [(s, k, rule) for s in S for k, rate in (("twin", 0.0), ("none", 0.01)) for rule in ("half", "1pc") if (lambda a, b: a["recall"] != b["recall"] or abs(a["false_alarms"] - b["false_alarms"]) > 5e-4)(g(new, s, k, rate, rule), g(old, s, k, rate, rule))]
print("GUARD", "passed" if not bad else f"FAILED {bad}")
for rule in ("1pc", "half"):
    for s in S:
        t, n, c = g(new, s, "twin", 0.0, rule), g(new, s, "none", 0.01, rule), g(new, s, "c2", 0.01, rule); ctl = max(t["accepted_all"]["c2"], n["accepted_all"]["c2"]); add = c["accepted_all"]["c2"] - ctl
        gate = t["recall"] >= .70 and c["extra_false_alarms"] <= .02 and c["recall_loss"] <= .02
        print(rule, s, f"added {add:+.4f} accepted {c['accepted_all']['c2']:.4f} controls {ctl:.4f} gate {gate} extra FA {c['extra_false_alarms']:+.4f} recall loss {c['recall_loss']:+.4f} thr {c['threshold']:.3f}")
