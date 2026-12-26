"""Verdict of RULES_LGBM.md. Every guard is enforced here. usage: judge.py SCOREDIR STORED.jsonl..."""
import json, sys, numpy as np
D, SEEDS = sys.argv[1], (5309, 3407, 9001); logit = lambda p: float(np.log(p / (1 - p)))
st = {}
for f in sys.argv[2:]:
    for l in open(f):
        r = json.loads(l) if l.startswith("{") else {}
        if r.get("model") == "lgbm" and r.get("rate") in (0.0, 0.01) and "accepted_all" in r: st[r["config"].split(".npz")[0], r["poison"], r["seed"], r["rule"]] = r["accepted_all"]
L = {(c, k, s): dict(np.load(f"{D}/{c}__{k}__{s}.npz")) for c in ("unsw_goflows", "unsw_one_copy", "cic_goflows", "cic_nprobe") for k in ("twin", "none", "typed", "p1", "p2") for s in SEEDS}
def thr(c, k, s, t): return float(np.quantile(L[c, k, s]["val_benign"], .99, method="higher")) if t == "strict" else logit(t)
acc = lambda c, k, s, v, t: float((L[c, k, s]["s_" + v] <= thr(c, k, s, t)).mean())
worst = 0; n = 0
for (c, k, s) in L:
    for rule, t in (("1pc", "strict"), ("half", .5)):
        a = st[c, k, s, rule]
        for v in ("plain", "typed", "p1", "p2"): worst = max(worst, abs(a[v] - acc(c, k, s, v, t))); n += 1
print(f"guard 1: {n} stored values, largest difference {worst:.6f}")
if worst > .001: sys.exit("STOP: the stored values do not repeat")
add = lambda c, k, s, t: acc(c, k, s, k, t) - max(acc(c, "twin", s, k, t), acc(c, "none", s, k, t)); fa = lambda c, k, s, t: float((L[c, k, s]["test_benign"] > thr(c, k, s, t)).mean())
def gate(c, k, s, t): r = 1 - acc(c, "twin", s, "plain", t); return r >= .70 and fa(c, k, s, t) - fa(c, "twin", s, t) <= .02 and r - (1 - acc(c, k, s, "plain", t)) <= .02
word = {}
for d, g, q in (("UNSW-NB15", "unsw_goflows", "unsw_one_copy"), ("CIC-IDS-2017", "cic_goflows", "cic_nprobe")):
    for t in ("strict", .05, .1, .2, .3, .5):
        A = [add(g, "p1", s, t) for s in SEEDS]; B = [add(q, "p1", s, t) for s in SEEDS]; C = [add(q, "p2", s, t) for s in SEEDS]; G = [gate(g, "p1", s, t) for s in SEEDS]; H = [gate(q, k, s, t) for k in ("p1", "p2") for s in SEEDS]
        w = "NOT READABLE" if not (all(G) and all(H) and min(C) >= .30) else "HOLDS" if min(A) >= .5 and max(B) <= .05 else "FAILS"; word[d, t] = w
        r = lambda q: " ".join(f"{x:+.3f}" for x in q); print(f"{d:13s}{t!s:7s}{w:13s}| go-flows p1 {r(A)} gate {sum(G)}/3 | nProbe p1 {r(B)} | nProbe p2 {r(C)} gate {sum(H)}/6 | false alarms max {max(fa(c, k, s, t) for c in (g, q) for k in ('twin', 'p1', 'p2') for s in SEEDS if (c, k, s) in L):.4f}")
        print("              typed-poisoned model, accepted:", " | ".join(f"{c} typed {min(acc(c, 'typed', s, 'typed', t) for s in SEEDS):.4f}-{max(acc(c, 'typed', s, 'typed', t) for s in SEEDS):.4f} packet 1 {min(acc(c, 'typed', s, 'p1', t) for s in SEEDS):.4f}-{max(acc(c, 'typed', s, 'p1', t) for s in SEEDS):.4f}" for c in (g, q)))
ok = [d for d in ("UNSW-NB15", "CIC-IDS-2017") if all(word[d, t] == "HOLDS" for t in (.05, .1, .2, .3))]
print("VERDICT:", "CARRIES OVER" if len(ok) == 2 else "ONE DATASET " + ok[0] if ok else "PARTLY, " + str(sum(word[d, t] == "HOLDS" for d, t in word if t in (.05, .1, .2, .3))) + " of 8")
