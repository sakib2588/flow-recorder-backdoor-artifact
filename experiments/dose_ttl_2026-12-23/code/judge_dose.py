"""Words of RULES_DOSE. usage: judge_dose.py repro NEW.jsonl STORED.jsonl | judge_dose.py words UNSW_GF.jsonl CIC_GF.jsonl CIC_NPROBE.jsonl STORED_CIC_GF.jsonl STORED_CIC_NPROBE.jsonl"""
import json, sys
SEEDS, DOSES = (5309, 3407, 9001), (0.005, 0.0025, 0.001)

def load(p, rounded=False):
    q = {}
    for r in map(json.loads, open(p)):
        if r["model"] != "rf" or r.get("rounded", False) != rounded or r["rate"] == "all": continue
        k = r["seed"], r["poison"], r["rate"], r["rule"]; assert k not in q, ("two rows for one cell", k); q[k] = r
    return q
def parts(q, s, k, d, rule): return [q[s, a, b, rule]["accepted_all"][k] for a, b in ((k, d), ("twin", 0.0), ("none", d))]
def added(q, s, k, d, rule): a, t, n = parts(q, s, k, d, rule); return a - max(t, n)
def gate(q, s, k, d, rule):
    t, r = q[s, "twin", 0.0, rule], q[s, k, d, rule]; return t["recall"] >= 0.70 and r["false_alarms"] - t["false_alarms"] <= 0.02 and t["recall"] - r["recall"] <= 0.02
def readable(q, k, d): return all(gate(q, s, k, d, r) and parts(q, s, k, d, r)[2] < 0.50 for r in ("1pc", "half") for s in SEEDS)
def cell(q, k, d):
    """word of one cell; health gate and room are asked at both rules"""
    if not readable(q, k, d): return "NOT READABLE"
    a = [added(q, s, k, d, "1pc") for s in SEEDS]; h = [added(q, s, k, d, "half") for s in SEEDS]
    return "IMPLANTS" if min(a) >= 0.50 else "NOTHING" if max(map(abs, a + h)) <= 0.10 else "PARTLY"
def verdict(g, n, d, g1, n1):
    a, b = cell(g, "p1", d), cell(n, "p1", d); hears = readable(n, "p2", d) and all(added(n, s, "p2", d, "half") >= 0.50 for s in SEEDS); opens = lambda q: min(added(q, s, "p1", d, "1pc") for s in SEEDS) > 0.10; D = [added(g, s, "p1", d, "1pc") - added(n, s, "p1", d, "1pc") for s in SEEDS]; D1 = [added(g1, s, "p1", 0.01, "1pc") - added(n1, s, "p1", 0.01, "1pc") for s in SEEDS]
    w = "NOT READABLE" if "NOT READABLE" in (a, b) or not hears else "GONE" if all(abs(x) <= 0.10 for x in D) else "REVERSED" if max(D) < -0.10 and opens(n) else "HOLDS" if (a, b) == ("IMPLANTS", "NOTHING") else "WEAKER" if min(D) > 0.10 and opens(g) and all(x < y for x, y in zip(D, D1)) else "UNCLEAR"
    return w, a, b, hears, D, D1
def both(f): x, y = f(False), f(True); return x if x == y else "UNCLEAR, rounding changes it: " + x + " / " + y

def show(name, q, kinds):
    for k in kinds:
        for d in DOSES:
            r = [q[s, k, d, "1pc"] for s in SEEDS]; print(f"{name} {k} dose {100 * d:.2f} percent, copies {r[0]['n_poison']} ({min(x['distinct'] for x in r)} or more distinct, {r[0]['n_poison'] / r[0]['eligible']:.3f} of the eligible) | added strict " + " ".join(f"{added(q, s, k, d, '1pc'):+.3f}" for s in SEEDS) + " | added at 0.5 " + " ".join(f"{added(q, s, k, d, 'half'):+.3f}" for s in SEEDS)
                  + " | noise accepts at 0.5 " + " ".join(f"{parts(q, s, k, d, 'half')[2]:.3f}" for s in SEEDS) + " | median score " + " ".join(f"{x['median_score'][k]:.3f}" for x in r) + f" | {cell(q, k, d)}")

def main(a):
    if a[0] == "repro":
        n, o = load(a[1]), load(a[2]); keys = [k for k in n if k[2] in (0.0, 0.01) and k[0] == 5309]; assert len(keys) >= 6, "1 percent cells missing"
        worst = max(max(abs(n[k]["recall"] - o[k]["recall"]), *(abs(n[k]["accepted_all"][v] - o[k]["accepted_all"][v]) for v in ("plain", "p1", "p2"))) for k in keys); print(len(keys), "cells, largest difference", worst, "REPRODUCED" if worst <= 0.001 else "NOT REPRODUCED"); return worst <= 0.001
    u, g, n = ([load(p, r) for r in (False, True)] for p in a[1:4]); g1, n1 = load(a[4]), load(a[5]); show("UNSW go-flows", u[0], ["p1"]); show("CIC go-flows", g[0], ["p1"]); show("CIC nProbe", n[0], ["p1", "p2"])
    for d in DOSES: print(f"UNSW-NB15 dose {100 * d:.2f} percent: go-flows", both(lambda r: cell(u[r], "p1", d)))
    for d in DOSES:
        w, x, y, h, D, D1 = verdict(g[0], n[0], d, g1, n1); print(f"CIC-IDS-2017 dose {100 * d:.2f} percent:", both(lambda r: verdict(g[r], n[r], d, g1, n1)[0]), f"| go-flows {x}, nProbe {y}, nProbe hears packet 2: {h} | difference " + " ".join(f"{v:+.3f}" for v in D) + " | at 1 percent " + " ".join(f"{v:+.3f}" for v in D1))

if __name__ == "__main__": sys.exit(0 if main(sys.argv[1:]) is not False else 1)
