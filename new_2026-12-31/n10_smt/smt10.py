"""smt10.py [PER] : z3 against the frozen solver on the same rows. Run with uv run --with z3-solver --with numpy."""
import sys,json,pathlib,collections,hashlib,math,time,csv,multiprocessing as mp
H=pathlib.Path(__file__).resolve().parent; R=H.parent; PER=int(sys.argv[1]) if len(sys.argv)>1 else 15; LIMIT="60 s a question"
sys.path[:0]=[str(R/"n7_fresh"),str(R/"n4_novelty"),str(R/"n3_novelty")]; sys.argv=["n4a_goflows.py"]
import n4a_goflows as n4, select7, gsolve, z3
COLS=[c for c in n4.COLS if "Milliseconds" not in c and "_interPacket" not in c]; ST=((2,10),(11,25),(26,50),(51,100),(101,200))
FLD={"ipTTL":("TTL",0,255),"ipTotalLength":("IP length",40,65535),"tcpWindowSize":("window",0,65535)}; DR=("forward","backward")
tol=lambda c:min(1e-6*max(1.,abs(c)),.005)
def field(row,name,d,k):
    lo,hi=FLD[name][1:]; g=lambda s:row[f"apply({s}({name}),{d})"]; mn,mx,me,sd=g("min"),g("max"),g("mean"),g("stdev")
    if None in(mn,mx,me) or mn!=int(mn) or mx!=int(mx) or not lo<=mn<=mx<=hi: return "unsat",None,"range"
    mn,mx=int(mn),int(mx); M=mx-mn; a,b=math.ceil(k*(me-tol(me))),math.floor(k*(me+tol(me)))
    if name=="ipTotalLength": o=row[f"apply(octetTotalCount,{d})"]; a,b=max(a,math.ceil(o-tol(o))),min(b,math.floor(o+tol(o)))
    a,b=a-k*mn,b-k*mn
    if a>b: return "unsat",None,"mean"
    if k>1 and sd is None: return "unsat",None,"blank"
    f=(k-1)*k; vl,vh=(math.ceil(max(0.,sd-tol(sd))**2*f),math.floor((sd+tol(sd))**2*f)) if k>1 else (0,0)
    def build(s,x,S,q):
        s.add(x[0]==0,x[-1]==M,S>=a,S<=b)
        if k>1:
            if a==b: s.add(q>=-((-(vl+a*a))//k),q<=(vh+a*a)//k)      # the sum is known: the sum of squares lies between two known numbers
            else: s.add(k*q-S*S>=vl,k*q-S*S<=vh)
    for enc,sec in(("real",10),("int",25),("bv",25)):
        if enc=="bv":
            if a!=b: continue
            B=max(1,M.bit_length()); W=2*B+k.bit_length()+2; ql,qh=-((-(vl+a*a))//k),(vh+a*a)//k
            if k>1 and (ql>qh or ql>=1<<W): return "unsat",None,"bounds"
            s=z3.SolverFor("QF_FD"); x=[z3.BitVec(f"x{i}",B) for i in range(k)]; E=[z3.ZeroExt(W-B,v) for v in x]; s.add(x[0]==0,x[-1]==M,*[z3.ULE(x[i],x[i+1]) for i in range(k-1)],sum(E[1:],E[0])==a)
            if k>1: q=sum((v*v for v in E[1:]),E[0]*E[0]); s.add(z3.UGE(q,ql),z3.ULE(q,min(qh,(1<<W)-1)))
        else:
            s=z3.Solver(); x=[(z3.Real if enc=="real" else z3.Int)(f"x{i}") for i in range(k)]; s.add(*[x[i]<=x[i+1] for i in range(k-1)]); build(s,x,z3.Sum(x),z3.Sum([v*v for v in x]))
        s.set("timeout",sec*1000); r=str(s.check())
        if r=="unsat": return r,None,enc
        if r=="sat" and enc!="real": return r,[mn+s.model().eval(v,model_completion=True).as_long() for v in x],enc
    return "unknown",None,"time"
def flags(row,n,m,left=60.):
    N=n+m; B={"tcpSyn":2,"tcpAck":16,"tcpFin":1,"tcpPsh":8,"_tcpCwr":128}; s=z3.Solver(); s.set("timeout",max(1,int(left*1000)))
    side=[z3.Bool(f"s{i}") for i in range(N)]; F={b:[z3.Bool(f"{b}{i}") for i in range(N)] for b in B}; cnt=lambda L,v:z3.PbEq([(z,1) for z in L],v)
    s.add(z3.Not(side[0]),cnt(side,m))
    for b in B:
        for d,w in zip(DR,(False,True)):
            v=row[f"apply({b}TotalCount,{d})"]
            if v is None or v!=int(v) or not 0<=v<=N: return "unsat",None
            s.add(cnt([z3.And(F[b][i],side[i]==w) for i in range(N)],int(v)))
    fc=fs=ac=as_=z3.BoolVal(False)
    for i in range(N):
        f,a,c=F["tcpFin"][i],F["tcpAck"][i],z3.Not(side[i]); q=[z3.Bool(f"q{j}_{i}") for j in range(4)]
        s.add(q[0]==z3.Or(fc,z3.And(c,f)),q[1]==z3.Or(fs,z3.And(side[i],f)),q[2]==z3.Or(ac,z3.And(side[i],fc,a)),q[3]==z3.Or(as_,z3.And(c,fs,a))); fc,fs,ac,as_=q
        if i<N-1 and n4.E2[1]: s.add(z3.Not(z3.And(*q)))
    r=str(s.check())
    if r!="sat": return r,None
    M=s.model(); t=lambda e:z3.is_true(M.eval(e,model_completion=True)); return r,[(int(t(side[i])),sum(v for b,v in B.items() if t(F[b][i]))) for i in range(N)]
def by_z3(row):
    t0=time.time(); n,m=int(row["apply(packetTotalCount,forward)"]),int(row["apply(packetTotalCount,backward)"]); V={}; late=[]; r,fl=flags(row,n,m)
    if r=="unsat": return "IMPOSSIBLE",time.time()-t0,"flags"
    if r!="sat": late.append("flags")
    for name in FLD:
        for d,k in zip(DR,(n,m)):
            r,v,e=field(row,name,d,k)
            if r=="unsat": return "IMPOSSIBLE",time.time()-t0,f"{name} {d} {e}"
            if r!="sat": late.append(name+" "+d)
            V[name,d]=v
    if late: return "UNDECIDED",time.time()-t0,", ".join(late)
    ix=[0,0]; P=[]
    for i,(sd,f) in enumerate(fl): P.append({"side":("client","server")[sd],"flags":f,"us":i*1000,"TOS byte":0,**{FLD[a][0]:V[a,DR[sd]][ix[sd]] for a in FLD}}); ix[sd]+=1
    bad=[c for c in COLS if not gsolve.matches(gsolve.eval_rule(P,n4.rules[c],n4.BL.get(c)),row[c])]; e=gsolve.ends([(p["side"],p["flags"]) for p in P],n4.E2)
    return ("BUILT" if not bad and e in(None,len(P)-1) else "BUILT, WRONG"),time.time()-t0,str(bad[:3])
def both(j):
    a=n4.solve_one(dict(id=0,row=j["row"])); z=by_z3(j["row"]); return dict(kind=j["kind"],size=j["size"],packets=j["packets"],id=j["id"],ours=a["status"],ours_s=a["sec"],ours_why=str(a["why"])[:100],z3=z[0],z3_s=z[1],z3_why=z[2])
if __name__=="__main__":
    sys.argv=["x","n10","3000"]; import n7_goflows as n7
    old=n7.H; caps=[str(old/f"work/ctu{i}.pcap") for i in(20,21,23,24,26,28)]; n7.H=H; n7.tag="n10"
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as ex: P=dict(ex.map(n7.one,caps))
    Z,_=select7.pick(P,3000); del P; J=[]
    for a,b in ST:
        L=[]
        for i,d,k,r in Z:
            w=n4.target_row(r,COLS); n,m=w["apply(packetTotalCount,forward)"],w["apply(packetTotalCount,backward)"]
            if n>=2 and m>=1 and a<=n+m<=b: L.append((hashlib.md5(("n10"+i).encode()).hexdigest(),i,w,int(n+m)))
        for q,(_,i,w,p) in enumerate(sorted(L,key=lambda z:z[0])[:PER]):
            base=dict(size=f"{a}-{b}",packets=p,id=i); J.append(dict(base,kind="real",row=w)); f=dict(w); n=int(w["apply(packetTotalCount,forward)"])
            if q%2==0:
                mu=w["apply(mean(ipTTL),forward)"]; x=[mu]*n; x[0]+=1 if mu<128 else -1; e=sum(x)/n; f.update({"apply(min(ipTTL),forward)":min(x),"apply(max(ipTTL),forward)":max(x),"apply(mean(ipTTL),forward)":e,"apply(stdev(ipTTL),forward)":math.sqrt(sum((y-e)**2 for y in x)/n)}); kind="Bachl"
            else:
                nm=("ipTotalLength","tcpWindowSize")[q//2%2]; c=f"apply({('mean','stdev')[q//4%2]}({nm}),forward)"; f[c]=(f[c]+f[f"apply(max({nm}),forward)"])/2; kind="one cell"
            J.append(dict(base,kind=kind,row=f))
    J.sort(key=lambda j:hashlib.md5((j["id"]+j["kind"]).encode()).hexdigest()); print("rows",len(J),flush=True); O=[]
    with mp.get_context("fork").Pool(5) as p, open(H/f"work/rows_{PER}.jsonl","w") as o:
        for r in p.imap_unordered(both,J): O.append(r); o.write(json.dumps(r)+"\n"); o.flush()
    T=collections.Counter((r["size"],"real" if r["kind"]=="real" else "forged",s,r[s]) for r in O for s in("ours","z3")); A=[r for r in O if {r["ours"],r["z3"]}>={"BUILT","IMPOSSIBLE"} or "WRONG" in r["z3"]]
    tm=lambda s,L:[round(sorted(r[s] for r in L)[len(L)//2],3),round(max(r[s] for r in L),2)]
    res=dict(rows=len(O),limit_s=LIMIT,table=[[*k,c] for k,c in sorted(T.items())],time_median_max={f"{a}-{b}":dict(ours=tm("ours_s",[r for r in O if r["size"]==f"{a}-{b}"]),z3=tm("z3_s",[r for r in O if r["size"]==f"{a}-{b}"])) for a,b in ST},disagree=A)
    json.dump(res,open(H/f"n10_{PER}.json","w"),indent=1); [print(*k,c) for k,c in sorted(T.items())]; print(json.dumps(res["time_median_max"])); print("disagree",len(A)); [print(x) for x in A[:6]]
