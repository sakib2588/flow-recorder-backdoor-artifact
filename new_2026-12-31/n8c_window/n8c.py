import sys,json,math,random,pathlib,collections,multiprocessing as mp
import numpy as np
H=pathlib.Path(__file__).resolve().parent; R=H.parent; sys.path[:0]=[str(R/"n4_novelty"),str(R/"n3_novelty")]; NR=int(sys.argv[1]) if len(sys.argv)>1 else 3000; sys.argv=["n4a_goflows.py"]
import n4a_goflows as n4, gsolve
from record_goflows import record
COLS=[c for c in n4.COLS if "Milliseconds" not in c and "_interPacket" not in c]; W=lambda s:f"apply({s}(tcpWindowSize),forward)"; tol=lambda c:min(1e-6*max(1.,abs(c)),.005)
def writable(n,mn,mx,me,sd):
    """complete search: does any list of n integers with these least, greatest, mean and sd exist"""
    mn,mx=int(mn),int(mx)
    for S in range(math.ceil(n*(me-tol(me))),math.floor(n*(me+tol(me)))+1):
        lo=(n-1)*max(0.,sd-tol(sd))**2+S*S/n-1e-4; hi=(n-1)*(sd+tol(sd))**2+S*S/n+1e-4; s=S-mn-mx; a,b=math.ceil(lo)-mn*mn-mx*mx,math.floor(hi)-mn*mn-mx*mx
        if n==3:
            if mn<=s<=mx and a<=s*s<=b: return True
            continue
        z=np.arange(mn,mx+1,dtype=np.int64) if n==5 else np.zeros(1,np.int64); t=s-z; A=2*(a-z*z)-t*t; B=2*(b-z*z)-t*t      # x+y=t, d=x-y: d*d=2(x*x+y*y)-t*t
        k=B>=0; t,A,B=t[k],np.maximum(A[k],0),B[k]; big=np.sqrt(B.astype(float)).astype(np.int64); big+=((big+1)**2<=B); big-=(big**2>B)
        lim=np.minimum(t-2*mn,2*mx-t); d=np.minimum(big,lim); d-=((d-t)%2!=0)      # greatest allowed difference of the right parity
        if len(d) and bool(np.any((d>=0)&(d*d>=A))): return True
    return False
def make(i):
    G=random.Random(f"n8c{i}"); n=G.choice((3,4,5)); c=G.randint(0,65535); w=[c if i%2 and G.random()<.5 else G.randint(0,65535) for _ in range(n)]
    P=[dict(side="client",flags=16,TTL=64,window=x,us=k*1000,**{"IP length":40,"TOS byte":0}) for k,x in enumerate(w)]+[dict(side="server",flags=16,TTL=64,window=1000,us=n*1000,**{"IP length":40,"TOS byte":0})]
    r={c:gsolve.eval_rule(P,n4.rules[c],n4.BL.get(c)) for c in COLS}; moved=False
    if i%3 and max(w)>min(w):
        q=(n-1)*r[W("stdev")]**2+2*G.choice((-1,1))*int(10**G.uniform(0,6.7))
        if q>0: r[W("stdev")]=math.sqrt(q/(n-1)); moved=True
    a=n4.solve_one(dict(id=i,row=r)); return dict(id=i,n=n,moved=moved,row=r,truth=writable(n,*(r[W(s)] for s in("min","max","mean","stdev"))),status=a["status"],packets=a["packets"],sec=a["sec"])
if __name__=="__main__":
    with mp.get_context("fork").Pool(5) as p: O=p.map(make,range(NR),chunksize=10)
    T=collections.Counter(("moved" if o["moved"] else "real",o["n"],"writable" if o["truth"] else "not writable",o["status"]) for o in O); [print(*k,c) for k,c in sorted(T.items())]
    B=[o for o in O if o["status"]=="BUILT"]; plan=n4.write_pcap(B,H/"work/b.pcap"); got=collections.defaultdict(list)
    for r in record(H/"work/b.pcap",H/"work/rec"): got[int(r["sourceTransportPort"]) if r["sourceTransportPort"]!="5555" else int(r["destinationTransportPort"])].append(r)
    ok=0; miss=collections.Counter()
    for o,q in zip(B,plan):
        g=got[q["port"]]
        if len(g)!=1: miss[f"{len(g)} rows"]+=1; continue
        v=n4.numrow(g[0],COLS); bad=[c for c in COLS if not gsolve.matches(None if v[c]!=v[c] else v[c],o["row"][c])]; ok+=not bad; miss.update(bad)
    wrong=[o for o in O if (o["status"]=="BUILT" and not o["truth"]) or (o["status"]=="IMPOSSIBLE" and o["truth"])]; ctl=[o for o in O if not o["moved"]]
    res=dict(rows=len(O),wrong=len(wrong),undecided=sum(o["status"]=="UNDECIDED" for o in O),control=[sum(o["truth"] for o in ctl),len(ctl)],replayed=[ok,len(B)],misses=dict(miss),table=[[*k,c] for k,c in sorted(T.items())],slowest=max(o["sec"] for o in O)); json.dump(res,open(H/f"n8c_{NR}.json","w"),indent=1); json.dump(wrong,open(H/"work/wrong.json","w"),default=str); print({k:v for k,v in res.items() if k!="table"}); [print("WRONG",{k:o[k] for k in("n","moved","truth","status")},[o["row"][W(s)] for s in("min","max","mean","stdev")]) for o in wrong[:5]]
