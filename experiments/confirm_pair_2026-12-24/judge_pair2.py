"""Reads the three frozen tests (RULES.md, RULES_ARGUS.md) and prints each word. usage: judge_pair2.py FOLDER [twin]. Copy of judge_pair.py with the repairs of DEPARTURES.md. Written December 24 before any new-seed row was read."""
import json, sys, pathlib
D = pathlib.Path(sys.argv[1]); NEW = (2711, 4421, 6029, 7457, 8663)
def load(f): return {(r["seed"], r["poison"]): r for r in map(json.loads, open(D / f))}
ALL = len(sys.argv) < 3   # second argument: shares over the flows that the clean twin detects
def sh(r, rule, v): q = r["rules"][rule]; return q["accepted"][v] / q["scored"] if "accepted" in q and not ALL else q["accepted_all"][v] / of(r, rule)
def of(r, rule): return r["rules"][rule].get("of_all", r.get("of_all"))
def n(r, rule, v): q = r["rules"][rule]; return q["accepted_all"][v]
def ok(R, s, k, rule="half"): q = R[s, k]["rules"][rule]; return q["extra_false_alarms"] <= .02 and q["recall_loss"] <= .02 and R[s, "twin"]["rules"][rule]["recall"] >= .70
def word(R, k, real):   # typed accepted, real packet edit near unedited, health kept
    c = [(sh(R[s, k], "half", k), sh(R[s, k], "half", real), sh(R[s, k], "half", "plain"), ok(R, s, k)) for s in NEW]
    return c, all(t >= .90 and p - u <= .02 and h for t, p, u, h in c), any(t - p < .50 for t, p, u, h in c)
def show(R, k, V):
    for s in sorted({s for s, _ in R}):
        for rule in ("half", "1pc"):
            if (s, k) in R: r = R[s, k]; print(f"   {s} {rule:4} poison {k:5}", {v: n(r, rule, v) for v in V}, "of", of(r, rule), "| noise", {v: n(R[s, "none"], rule, v) for v in V}, "| twin most", max(n(R[s, "twin"], rule, v) for v in V), "gate", ok(R, s, k, rule))
TOL = {("unsw_one_copy", "none", "typed"): 54, ("unsw_one_copy", "none", "p1"): 42, ("unsw_goflows", "none", "typed"): 40, ("unsw_goflows", "none", "p1"): 40}   # flows at exactly 0.5, diagnose/tie_output.txt
def guard(R, want):
    bad = [(k, v, n(R[3407, k], "half", v), w) for (k, v), w in want.items() if abs(n(R[3407, k], "half", v) - w) > (TOL.get((t, k, v), 2))]; print("   GUARD", "passed" if not bad else f"FAILED {bad}"); return not bad
G = {"unsw_one_copy": {("typed", "typed"): 45263, ("typed", "p1"): 19, ("typed", "plain"): 19, ("none", "typed"): 16330, ("none", "p1"): 16358}, "cic_nprobe": {("typed", "typed"): 61351, ("typed", "p1"): 746, ("typed", "plain"): 746, ("none", "typed"): 1572, ("none", "p1"): 670},
     "unsw_goflows": {("typed", "typed"): 45334, ("typed", "p1"): 45275, ("typed", "plain"): 6, ("none", "typed"): 15232, ("none", "p1"): 15234}, "cic_goflows": {("typed", "typed"): 61315, ("typed", "p1"): 60849, ("typed", "plain"): 32, ("none", "typed"): 1114, ("none", "p1"): 671}}
for t, want in G.items():
    print("TEST 1", t); R = load(f"confirm_{t}.jsonl"); assert len(R) == 24, len(R); g = guard(R, want); show(R, "typed", ("typed", "p1", "p2", "plain"))
    if "nprobe" in t or t == "unsw_one_copy": c, yes, no = word(R, "typed", "p1"); w = "CONFIRMED" if yes else "NOT CONFIRMED" if no else "PARTLY"
    else:
        c = [(sh(R[s, "typed"], "half", "typed"), sh(R[s, "typed"], "half", "p1"), max(sh(R[s, k], "half", "p1") for k in ("twin", "none"))) for s in NEW]; w = "BEHAVES AS SAID" if all(abs(a - b) <= .05 and b - m >= .50 for a, b, m in c) else "DOES NOT BEHAVE AS SAID"
    print("   WORD", w if g else "NO READING, guard failed"); print("   packet-poisoned model"); show(R, "p1", ("typed", "p1", "plain"))
print("TEST 2 Hoyheim trigger"); R = load("hoy.jsonl"); assert len(R) == 30, len(R)
for e, a in (("e1", "a1"), ("e2", "a12")):
    show(R, e, (e, "a1", "a2", "a12", "plain")); c, yes, _ = word(R, e, a)
    w = "SAME SPLIT" if yes else "NO COMPARISON" if any(t < .50 for t, *_ in c) else "AGAINST US" if any(p - u >= .50 for _, p, u, _ in c) else "PARTLY"; print("   WORD", e, w)
a2 = [sh(R[s, "e1"], "half", "a2") for s in NEW]; print("   a2 under e1:", "REACHES" if min(a2) >= .90 else "number only", [round(x, 4) for x in a2])
for k in ("a1", "a12"): show(R, k, ("e1", "e2", "a1", "a2", "a12", "plain"))
print("TEST 3 Argus"); R = load("argus.jsonl"); assert len(R) == 24, len(R); print("  ", [l.strip() for l in open(D / "argus.log") if "GUARD" in l]); g = guard(R, {("typed", "typed"): 44952, ("typed", "t1"): 347, ("typed", "plain"): 0})
show(R, "typed", ("typed", "t1", "t2", "tL", "plain")); c, yes, no = word(R, "typed", "t1"); print("   WORD", ("CONFIRMED" if yes else "NOT CONFIRMED" if no else "PARTLY") if g else "NO READING, guard failed"); show(R, "t1", ("typed", "t1", "tL", "plain"))
