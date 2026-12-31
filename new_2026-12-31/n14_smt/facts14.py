"""facts14.py : every go-flows number that the paper text may use, from out/goflows.jsonl (rerun merged) and, for comparison, out/go.jsonl. Writes z3_figure.json for Fig. 7b."""
import json,collections,os
Z=("2-10","11-25","26-50","51-100","101-200")
def show(f):
    R=[json.loads(l) for l in open(f)]; n=lambda k,s,v,z=None:sum(r["kind"]==k and r[s]==v and(z is None or r["size"]==z) for r in R); real=[r for r in R if r["kind"]=="real"]; ch=[r for r in R if r["kind"]!="real"]
    print("==",f,len(R),"real",len(real),"changed",len(ch))
    for s in("ours","z3"): print(s,"real built",n("real",s,"BUILT"),"undecided",n("real",s,"UNDECIDED"),"impossible",n("real",s,"IMPOSSIBLE"),"| changed",dict(collections.Counter(r[s] for r in ch)))
    B={s:[n("real",s,"BUILT",z) for z in Z] for s in("ours","z3")}; print("real built by size",B,"of",[sum(r["size"]==z for r in real) for z in Z])
    imp=[r for r in ch if r["ours"]=="IMPOSSIBLE"]; bl=[r for r in ch if r["ours"]=="BUILT"]; print("changed: ours impossible",len(imp),"z3 on them",dict(collections.Counter(r["z3"] for r in imp)),"| ours built",len(bl),"z3 on them",dict(collections.Counter(r["z3"] for r in bl)))
    print("contradictions",sum({r["ours"],r["z3"]}>={"BUILT","IMPOSSIBLE"} for r in R),"wrong lists",sum("WRONG" in r["z3"] or "WRONG" in r["ours"] for r in R),"| z3 answers where ours is undecided",sum(r["ours"]=="UNDECIDED" and r["z3"]!="UNDECIDED" for r in R))
    for s in("ours","z3"):
        for nm,L in(("real",real),("changed",ch)): t=sorted(r[s+"_s"] for r in L); print(f"  seconds {s} {nm}: median {t[len(t)//2]:.3f} greatest {t[-1]:.1f} | over 1 s: {sum(x>1 for x in t)}")
    w=collections.Counter(x.strip() for r in R if r["z3"]=="UNDECIDED" for x in r["z3_why"].split(",")); print("z3 open questions",w.most_common()); print("largest real row z3 built",max(r["packets"] for r in real if r["z3"]=="BUILT")); print("pass level 2: z3 built",round(100*n("real","z3","BUILT")/len(real),1),"percent of real rows, under 80:",n("real","z3","BUILT")<.8*len(real)); return B
show("out/go.jsonl"); B=show("out/goflows.jsonl"); json.dump(dict(sizes=Z,rows=30,**B),open("z3_figure.json","w")); print("z3_figure.json",B)
