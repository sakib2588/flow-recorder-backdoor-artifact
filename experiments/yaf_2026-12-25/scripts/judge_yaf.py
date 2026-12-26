"""usage: judge_yaf.py PRED.json RECORDED.json NPROBE.json   words and limits of RULES_YAF.md"""
import json, sys; from fractions import Fraction as F
P, R, N = (json.load(open(f)) for f in sys.argv[1:4]); GROUP_C = "dscp@1 dscp@2 dscp@all|cwr flag@1|cwr flag@2|cwr flag@last|push flag@2|push flag@last|delay 1 ms@2|delay 1 ms@last".replace("dscp@1 dscp@2 dscp@all", "dscp@1|dscp@2|dscp@all").split("|")
word = lambda c, n: "REACHES" if F(c, n) >= F(9, 10) else "NO" if F(c, n) <= F(1, 20) else "PARTLY"
FIELD = lambda e: "REACHES" if e in GROUP_C else "NO"
border = lambda c, n: F(88, 100) <= F(c, n) <= F(92, 100) or F(3, 100) <= F(c, n) <= F(7, 100)
s = {k: [0, 0] for k in ("C", "all")}; w = {"rules": 0, "field list": 0, "nProbe": 0}
if R["no edit, recorded again"]: sys.exit("NOT JUDGED: YAF differs from itself on the plain capture")
assert set(P["cells"]) == set(k for k in R if "@" in k) and len(P["cells"]) == 21
for e, (p, n, _) in P["cells"].items():
    r, m = R[e]; assert m == n; count = abs(p - r) * 50 <= n; wd = count if border(p, n) else word(p, n) == word(r, n)
    for g in ("all",) + (("C",) if e in GROUP_C else ()): s[g][0] += wd; s[g][1] += count
    if e in GROUP_C: w["rules"] += wd; w["field list"] += FIELD(e) == word(r, n); w["nProbe"] += word(*N[e]) == word(r, n)
    print(f"{e:16s} {'C' if e in GROUP_C else 'A'} predicted {p:6d} {word(p, n):8s} recorded {r:6d} {word(r, n):8s} of {n} | word {'right' if wd else 'WRONG'} count {'right' if count else 'WRONG'}")
c = len(GROUP_C); hold = [F(s["C"][0], c) >= F(95, 100), F(s["C"][1], c) >= F(9, 10)]; best = max(w["field list"], w["nProbe"])
print(f"group C: right words {s['C'][0]} of {c}, right counts {s['C'][1]} of {c} | all 21: {s['all'][0]}, {s['all'][1]} | right words by baseline {w} | records predicted {P['rows']} recorded {R['rows']}")
print("VERDICT:", "NOT INFORMATIVE" if best >= w["rules"] else "PREDICTED" if all(hold) else "PREDICTED IN PART" if hold[0] else "NOT PREDICTED")
