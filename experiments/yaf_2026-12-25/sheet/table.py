"""Per-capture rows for the YAF table, from the frozen files. Descriptive, the verdict is large/VERDICT.txt."""
import json; from fractions import Fraction as F
C="dscp@1|dscp@2|dscp@all|cwr flag@1|cwr flag@2|cwr flag@last|push flag@2|push flag@last|delay 1 ms@2|delay 1 ms@last".split("|")
word=lambda c,n:"R" if F(c,n)>=F(9,10) else "N" if F(c,n)<=F(1,20) else "P"
L=lambda p:json.load(open(p)); tot=[0]*4
for n,t in dict(zip("bruteforce-smb bruteforce-ssh dos-hulk dos-slowloris monday tuesday thursday friday".split(),["GeNIS, SMB guessing","GeNIS, SSH guessing","GeNIS, hulk","GeNIS, slowloris","CIC, Monday","CIC, Tuesday","CIC, Thursday","CIC, Friday"])).items():
    P,Q,R=L(f"large/pred/{n}.json"),L(f"large/pred2/{n}.json"),L(f"large/out/{n}.json"); N=L(("../predict_2026-12-24/bat/" if n.endswith("day") else "../genis_2026-12-23/out/")+n+"/nprobe.json")
    eq=[sum(X["cells"][e][0]==R[e][0] for e in X["cells"]) for X in (P,Q)]; fl=sum(word(*R[e])=="R" for e in C); np=sum(word(*N[e])==word(*R[e]) for e in C); pt=sum(word(*R[e])=="P" for e in C)
    tot[0]+=eq[0]; tot[1]+=eq[1]; tot[2]+=fl; tot[3]+=np
    print(f"{t} & {P['flows']:,} & {eq[0]} and {eq[1]} of 21 & {fl} of 10 & {np} of 10 & {pt} & {R['rows']:,} & {P['rows']-R['rows']:+d} & {Q['rows']-R['rows']:+d} \\\\")
print(tot)
