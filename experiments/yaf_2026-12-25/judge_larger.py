"""usage: judge_larger.py NAME=PRED.json:RECORDED.json:NPROBE.json ...  [--second NAME=PRED2.json ...]
Words and limits of RULES_YAF.md, pooled per dataset as in RULES_LARGER.md. Datasets: names of weekdays are CIC-IDS-2017, "trial" is the trial, all else GeNIS."""
import json, sys; from fractions import Fraction as F
C = "dscp@1|dscp@2|dscp@all|cwr flag@1|cwr flag@2|cwr flag@last|push flag@2|push flag@last|delay 1 ms@2|delay 1 ms@last".split("|")
word = lambda c, n: "REACHES" if F(c, n) >= F(9, 10) else "NO" if F(c, n) <= F(1, 20) else "PARTLY"
border = lambda c, n: F(88, 100) <= F(c, n) <= F(92, 100) or F(3, 100) <= F(c, n) <= F(7, 100)
ds = lambda n: "trial" if n == "trial" else "CIC-IDS-2017" if n.endswith("day") else "GeNIS"
load = lambda p: json.load(open(p))
a = sys.argv[1:]; k = a.index("--second") if "--second" in a else len(a); first = dict(x.split("=", 1) for x in a[:k]); second = dict(x.split("=", 1) for x in a[k + 1:])
def judge(which):
    T = {}
    for name, v in first.items():
        p, r, q = v.split(":"); P, R, N = load(p if which == 1 else second[name]), load(r), load(q); t = T.setdefault(ds(name), dict(n=0, w=0, c=0, field=0, nprobe=0, allw=0, allc=0, alln=0))
        if R["no edit, recorded again"]: print(name, "NOT JUDGED, YAF differs from itself"); continue
        if P["flows"] < 100: print(name, "under 100 edited flows, no reading"); continue
        assert set(P["cells"]) == {x for x in R if "@" in x} and len(P["cells"]) == 21
        s = [0, 0]
        for e, (pc, n, _) in P["cells"].items():
            rc, m = R[e]; assert m == n and n > 0; cnt = abs(pc - rc) * 50 <= n; wd = cnt if border(pc, n) else word(pc, n) == word(rc, n); t["allw"] += wd; t["allc"] += cnt; t["alln"] += 1
            if e in C: t["n"] += 1; t["w"] += wd; t["c"] += cnt; s[0] += wd; s[1] += cnt; t["field"] += word(rc, n) == "REACHES"; t["nprobe"] += word(*N[e]) == word(rc, n)
            if not (wd and cnt): print(f"   {name:15s}{e:16s} predicted {pc} {word(pc, n)}, recorded {rc} {word(rc, n)}, of {n}: word {'right' if wd else 'WRONG'}, count {'right' if cnt else 'WRONG'}")
        print(f"{name:15s} hard edits: words {s[0]} of 10, counts {s[1]} of 10 | records predicted {P['rows']} recorded {R['rows']}")
    for d, t in T.items():
        if not t["n"]: print(d, "NOT JUDGED"); continue
        v = "NOT INFORMATIVE" if t["field"] >= t["w"] else "PREDICTED" if F(t["w"], t["n"]) >= F(95, 100) and F(t["c"], t["n"]) >= F(9, 10) else "PREDICTED IN PART" if F(t["w"], t["n"]) >= F(95, 100) else "NOT PREDICTED"
        print(f"{d}: hard edits words {t['w']} of {t['n']}, counts {t['c']} of {t['n']} | field list right {t['field']}, nProbe's outcomes right {t['nprobe']} | all edits words {t['allw']} of {t['alln']}, counts {t['allc']} | VERDICT {v}")
print("== first writer"); judge(1)
if second:
    print("== second writer"); judge(2); same = tot = sw = 0
    for name, v in first.items():
        P, Q = load(v.split(":")[0]), load(second[name])
        for e in C: x, y = P["cells"][e], Q["cells"][e]; tot += 1; sw += word(x[0], x[1]) == word(y[0], y[1]); same += abs(x[0] - y[0]) * 50 <= x[1]
    print(f"the two writers agree on {sw} of {tot} words and {same} of {tot} counts of the hard edits")
