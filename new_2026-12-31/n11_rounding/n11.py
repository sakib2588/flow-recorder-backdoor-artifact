import sys,json,pathlib,collections,time
R=pathlib.Path(__file__).resolve().parent.parent; sys.path[:0]=[str(R/"n4_novelty"),str(R/"n3_novelty")]; LV=sys.argv[1]; sys.argv=["n4a_goflows.py"]
import n4a_goflows as n4
Z=[p["row"] for p in n4.PLAN[:100]]; D=("as is",6,4,3,2,1,0)
rd=lambda v,d:v if v is None or d=="as is" or v==int(v) else round(v,d)
def f(a): d,r=a; q={c:rd(v,d) for c,v in r.items()}; s=n4.solve_one(dict(id=0,row=q)); return d,s["status"],[str(x) for x in s["why"]] if isinstance(s["why"],list) else [str(s["why"])]
d=LV if LV=="as is" else int(LV); t=time.time(); T=collections.Counter(); C=collections.Counter()
with open(pathlib.Path(__file__).parent/f"level_{LV.replace(' ','_')}.jsonl","w") as o:
    for i,r in enumerate(Z):
        if time.time()-t>45: break
        _,s,w=f((d,r)); T[s]+=1; s=="IMPOSSIBLE" and C.update(x for x in w if "TotalCount" not in x); o.write(json.dumps([i,s,w])+"\n"); o.flush()
print(LV,"answered",sum(T.values()),dict(T),C.most_common(3),round(time.time()-t),"s")
