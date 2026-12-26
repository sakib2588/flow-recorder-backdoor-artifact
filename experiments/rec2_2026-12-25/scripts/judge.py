"""usage: judge.py tstat|nfpcapd PRED.json RECORDED.json NPROBE.json   words and limits of RULES_TSTAT_NFDUMP.md"""
import json, sys; from fractions import Fraction as F
who = sys.argv[1]; P, R, N = (json.load(open(f)) for f in sys.argv[2:5])
C = {"tstat": "ttl@1|ttl@2|ttl@3|ttl@last|ttl@all|window@1|window@2|window@last|window@all|push flag@2|push flag@last|ip id@1|ip id@all|delay 1 ms@2|delay 1 ms@last", "nfpcapd": "ttl@1|ttl@2|ttl@3|ttl@last|ttl@all|cwr flag@1|cwr flag@2|cwr flag@last|push flag@2|push flag@last|delay 1 ms@2|delay 1 ms@last|dscp@all"}[who].split("|")
word = lambda c, n: "REACHES" if F(c, n) >= F(9, 10) else "NO" if F(c, n) <= F(1, 20) else "PARTLY"
FIELD = lambda e: "NO" if e.startswith("ip id") else "REACHES"                          # every other group C cell has a column
border = lambda c, n: F(88, 100) <= F(c, n) <= F(92, 100) or F(3, 100) <= F(c, n) <= F(7, 100)
s = {k: [0, 0] for k in ("C", "all")}; w = {"rules": 0, "column list": 0, "nProbe": 0}
if R["no edit, recorded again"]: sys.exit("NOT JUDGED: the recorder differs from itself on the plain capture")
assert set(P["cells"]) == set(k for k in R if "@" in k) and len(P["cells"]) == 21 and set(C) <= set(P["cells"])
for e, (p, n) in P["cells"].items():
    r, m = R[e]; assert m == n; count = abs(p - r) * 50 <= n; wd = count if border(p, n) else word(p, n) == word(r, n)
    for g in ("all",) + (("C",) if e in C else ()): s[g][0] += wd; s[g][1] += count
    if e in C: w["rules"] += wd; w["column list"] += FIELD(e) == word(r, n); w["nProbe"] += word(*N[e]) == word(r, n)
    print(f"{e:16s} {'C' if e in C else 'A'} predicted {p:6d} {word(p, n):8s} recorded {r:6d} {word(r, n):8s} of {n} | word {'right' if wd else 'WRONG'} count {'right' if count else 'WRONG'}")
c = len(C); hold = [F(s["C"][0], c) >= F(95, 100), F(s["C"][1], c) >= F(9, 10)]; best = max(w["column list"], w["nProbe"])
print(f"group C: right words {s['C'][0]} of {c}, right counts {s['C'][1]} of {c} | all 21: {s['all'][0]}, {s['all'][1]} | right words by baseline {w} | records predicted {P['rows']} recorded {R['rows']}")
print("VERDICT:", "NOT INFORMATIVE" if best >= w["rules"] else "PREDICTED" if all(hold) else "PREDICTED IN PART" if hold[0] else "NOT PREDICTED")
