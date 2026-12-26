import json,collections
V=json.load(open("verdict.json")); S=[s for s in V["slices"] if s["judged"]]; T=collections.Counter()
for s in S:
    C=[c for c in s["cells"] if c["judged"] and c["group"]=="C"]; w=collections.Counter(c["recorded word"] for c in C)
    ex=sum(c["predicted"]==c["recorded"] for c in C); nz=[c for c in C if c["recorded"]>0]; exn=sum(c["predicted"]==c["recorded"] for c in nz)
    mapw=[c for c in C if not c["baseline unsw: right word"]]
    print(s["slice"],dict(w),"exact",ex,"of",len(C),"| nonzero cells",len(nz),"exact",exn,"| map wrong",len(mapw),"count only",sum(c["count only"] for c in C),"faults",s["faults"])
    for c in mapw: print("    map wrong:",c["cell"],c["baseline unsw: word"],"->",c["recorded word"],"predicted",c["predicted"],"recorded",c["recorded"],"of",c["edited flows"])
    for k in ["right word","right count"]: T[k]+=sum(c[k] for c in C); 
    for k in ["baseline unsw: right word","baseline unsw: right count","baseline field list: right word","baseline field list: right count"]: T[k]+=sum(c[k] for c in C)
    T["n"]+=len(C);T["exact"]+=ex;T["nz"]+=len(nz);T["nz exact"]+=exn; T["partly"]+=w["PARTLY"]; T["partly right count"]+=sum(c["right count"] for c in C if c["recorded word"]=="PARTLY")
    for k in ["right word","right count"]: T["all "+k]+=sum(c[k] for c in s["cells"] if c["judged"])
    # union rule: cell right by either baseline word
    T["either baseline word"]+=sum(c["baseline unsw: right word"] or c["baseline field list: right word"] for c in C)
print(dict(T))
by=collections.defaultdict(lambda:[0,0,0])
for s in S:
    for c in s["cells"]:
        if c["group"]=="C": b=by[c["cell"].split("|")[0]]; b[0]+=1; b[1]+=c["right word"]; b[2]+=c["right count"]
print(dict(by))
