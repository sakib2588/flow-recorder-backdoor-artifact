import json,sys
R=[json.loads(l) for l in open(sys.argv[1])]
ix={(r["seed"],r["model"],r["poison"],r["rate"],r["rule"]):r for r in R}
assert len(ix)==len(R),"double rows"
for M in ("rf","lgbm"):
    for rule in ("1pc","half"):
        for p in ("p1","p2"):
            out=[]
            for s in (5309,3407,9001):
                t,n,m=ix[s,M,"twin",0.0,rule],ix[s,M,"none",0.01,rule],ix[s,M,p,0.01,rule]
                add=m["accepted_all"][p]-max(t["accepted_all"][p],n["accepted_all"][p])
                gate=t["recall"]>=0.70 and m["extra_false_alarms"]<=0.02 and m["recall_loss"]<=0.02
                out.append((add,gate,m["recall_loss"],n["recall_loss"]))
            a=[o[0] for o in out]
            word="IMPLANTS" if min(a)>=0.5 else "NO EFFECT" if max(a)<=0.05 else "PARTIAL"
            print(M,rule,p,"added "+" ".join(f"{x:+.3f}" for x in a),"| gate",sum(o[1] for o in out),"/3 | recall loss",[round(o[2],4) for o in out],"| noise-model loss",[round(o[3],4) for o in out],"|",word)
