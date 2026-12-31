import json,collections
def load(f): return {r["n"]:r for r in map(json.loads,open(f))}
import sys
for tag,rf in(("np","np_n14_nprobe_as_frozen"),("np_margin","np_n14_nprobe")):
    A=load(f"out/{tag}.jsonl"); R=json.load(open(f"work/{rf}.json")); L=sorted([(n,s) for n,r in A.items() for s in("ours","z3") if r[s]=="BUILT"]); T=collections.defaultdict(list)
    for r in R: T[int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"])].append(r)
    B=collections.defaultdict(list); one=[]; two=[]
    for k,(n,s) in enumerate(L):
        if s!="z3": continue
        P=A[n]["z3_p"]; end=P[-1]["us"]; f=lambda c:next((p["us"] for p in P if c(p)),None); cf,sf,rs=f(lambda p:p["side"]=="client" and p["flags"]&1),f(lambda p:p["side"]=="server" and p["flags"]&1),f(lambda p:p["flags"]&4)
        d=lambda t:None if t is None else (end-t)/1e6
        both=None if None in(cf,sf) else max(cf,sf); g=T[10000+k]; sp=len(g)>1
        cut=None
        if sp: c=sorted(g,key=lambda x:int(x["FLOW_START_MILLISECONDS"])); cut=(int(c[1]["FLOW_START_MILLISECONDS"])-P[0]["us"]//1000)/1000
        rel=lambda t:None if t is None or cut is None else round(cut-(t-P[0]["us"])/1e6,2)
        (two if sp else one).append((d(both),d(rs),d(None if cf is None and sf is None else min(x for x in(cf,sf) if x is not None)),(end-P[0]["us"])/1e6,rel(both),rel(rs)))
    print(tag,"one row",len(one),"split",len(two)); fm=lambda x:sorted(v for v in x if v is not None)
    for i,nm in enumerate(("both FIN to end","RST to end","first FIN to end","whole duration")): a,b=fm(z[i] for z in one),fm(z[i] for z in two); print(f"  {nm}: one row n={len(a)} greatest {a[-4:]} | split n={len(b)} least {b[:4]}")
    print("  cut after both FIN",fm(z[4] for z in two)[:4],fm(z[4] for z in two)[-4:],"after RST",fm(z[5] for z in two)[:4]); print("  split with neither",sum(z[0] is None and z[1] is None for z in two))
