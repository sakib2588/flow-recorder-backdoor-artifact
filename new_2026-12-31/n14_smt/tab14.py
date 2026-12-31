"""tab14.py FILE.jsonl ... : verdict tables, disagreements and times"""
import json,collections,sys
for f in sys.argv[1:]:
    R=[json.loads(l) for l in open(f)]; print("==",f,len(R)); S=[s for s in("2-10","11-25","26-50","51-100","101-200","ttl","length","window","flags","joint") if any(r["size"]==s for r in R)]
    for k in sorted({r["kind"] for r in R}):
        for s in S:
            L=[r for r in R if r["kind"]==k and r["size"]==s]
            if L: print(f"{k:13}{s:8}{len(L):5}  ours",dict(collections.Counter(r["ours"] for r in L)),"| z3",dict(collections.Counter(r["z3"] for r in L)))
    print("contradictions",sum({r["ours"],r["z3"]}>={"BUILT","IMPOSSIBLE"} for r in R),"wrong lists",sum("WRONG" in r["z3"] for r in R)); D=[r for r in R if r["z3"]!="UNDECIDED"]
    for s,L in(("ours",R),("z3",R),("z3, decided",D)): t=sorted(r[s.split(",")[0]+"_s"] for r in L); print(f"seconds {s}: median {t[len(t)//2]:.3f}, greatest {t[-1]:.1f}, sum {sum(t):.0f}")
