"""solve14.py JOBS.json SECONDS WORKERS OUT.jsonl : the frozen solver and z3 on the same rows, one after the other in one process, the same wall-clock limit a row for each."""
import sys,json,time,signal,math,os,multiprocessing as mp,pathlib
H=pathlib.Path(__file__).resolve().parent; sys.path[:0]=[str(H/"solver"),str(H/"z3lib")]
import gsolve,z3
D=json.load(open(sys.argv[1])); SEC=float(sys.argv[2]); rules={c:tuple(r) for c,r in D["rules"].items()}; BL={c:(tuple(v) if isinstance(v,list) else v) for c,v in D["BL"].items()}; E2=tuple(D["E2"]); LIM=D["LIM"]; RG={k:tuple(v) for k,v in D["RG"].items()}; COLS=list(rules); NC,MC=D["N"],D["M"]
RANGE={**gsolve.DEFAULT_RANGES,**RG}; GO=D["rec"]=="goflows"; tol=lambda c:min(1e-6*max(1.,abs(c)),.005)
class Late(Exception): pass
def ring(*_): raise Late
def ours(row):
    t=time.time(); signal.signal(signal.SIGALRM,ring); signal.setitimer(signal.ITIMER_REAL,SEC)
    try: a=gsolve.solve(rules,BL,E2,dict(row),max_packets=200,max_steps=20000,ranges=RG,limits=LIM); r=(a["status"],str(a["columns"] or a["reason"])[:120],a["packets"])
    except Late: r=("UNDECIDED","time",[])
    finally: signal.setitimer(signal.ITIMER_REAL,0)
    return (*r,time.time()-t)
# ---- z3, one question per header field, because no rule joins two fields
SEED=[0]
def check(s,sec): s.set("timeout",max(1,int(sec*1000))); s.set("random_seed",SEED[0]); return str(s.check())
def moments(row,name,d,k,T0):
    """go-flows: k values of one field on one side with given least, greatest, mean and standard deviation. Three encodings share the time."""
    f={"TTL":"ipTTL","IP length":"ipTotalLength","window":"tcpWindowSize"}[name]; lo,hi=RANGE[name]; g=lambda s:row[f"apply({s}({f}),{d})"]; mn,mx,me,sd=g("min"),g("max"),g("mean"),g("stdev")
    if None in(mn,mx,me) or mn!=int(mn) or mx!=int(mx) or not lo<=mn<=mx<=hi: return "unsat",None
    mn,mx=int(mn),int(mx); X=mx-mn; a,b=math.ceil(k*(me-tol(me))),math.floor(k*(me+tol(me)))
    if name=="IP length": o=row[f"apply(octetTotalCount,{d})"]; a,b=max(a,math.ceil(o-tol(o))),min(b,math.floor(o+tol(o)))
    a,b=a-k*mn,b-k*mn
    if a>b or (k>1 and sd is None): return "unsat",None
    p=(k-1)*k; vl,vh=(math.ceil(max(0.,sd-tol(sd))**2*p),math.floor((sd+tol(sd))**2*p)) if k>1 else (0,0)
    for enc,share in(("real",.1),("bv",.5),("int",1.)):
        left=(T0-time.time())*share
        if left<=0: break
        if enc=="bv":
            if a!=b: continue
            B=max(1,X.bit_length()); W=2*B+k.bit_length()+2; ql,qh=-((-(vl+a*a))//k),(vh+a*a)//k
            if k>1 and (ql>qh or ql>=1<<W): return "unsat",None
            s=z3.SolverFor("QF_FD"); x=[z3.BitVec(f"x{i}",B) for i in range(k)]; E=[z3.ZeroExt(W-B,v) for v in x]; s.add(x[0]==0,x[-1]==X,*[z3.ULE(x[i],x[i+1]) for i in range(k-1)],sum(E[1:],E[0])==a)
            if k>1: q=sum((v*v for v in E[1:]),E[0]*E[0]); s.add(z3.UGE(q,ql),z3.ULE(q,min(qh,(1<<W)-1)))
        else:
            s=z3.Solver(); x=[(z3.Real if enc=="real" else z3.Int)(f"x{i}") for i in range(k)]; S=z3.Sum(x); q=z3.Sum([v*v for v in x]); s.add(*[x[i]<=x[i+1] for i in range(k-1)],x[0]==0,x[-1]==X,S>=a,S<=b)
            if k>1: s.add(*((q>=-((-(vl+a*a))//k),q<=(vh+a*a)//k) if a==b else (k*q-S*S>=vl,k*q-S*S<=vh)))
        r=check(s,left)
        if r=="unsat": return r,None
        if r=="sat" and enc!="real": return r,[mn+s.model().eval(v,model_completion=True).as_long() for v in x]
    return "unknown",None
def goflags(row,n,m,T0):
    N=n+m; B={"tcpSyn":2,"tcpAck":16,"tcpFin":1,"tcpPsh":8,"_tcpCwr":128}; s=z3.Solver(); side=[z3.Bool(f"s{i}") for i in range(N)]; F={b:[z3.Bool(f"{b}{i}") for i in range(N)] for b in B}; cnt=lambda L,v:z3.PbEq([(z,1) for z in L],v); s.add(z3.Not(side[0]),cnt(side,m))
    for b in B:
        for d,w in(("forward",False),("backward",True)):
            v=row[f"apply({b}TotalCount,{d})"]
            if v is None or v!=int(v) or not 0<=v<=N: return "unsat",None
            s.add(cnt([z3.And(F[b][i],side[i]==w) for i in range(N)],int(v)))
    st=[z3.BoolVal(False)]*4
    for i in range(N):
        f,a,c=F["tcpFin"][i],F["tcpAck"][i],z3.Not(side[i]); q=[z3.Bool(f"q{j}_{i}") for j in range(4)]; fc,fs,ac,as_=st
        s.add(q[0]==z3.Or(fc,z3.And(c,f)),q[1]==z3.Or(fs,z3.And(side[i],f)),q[2]==z3.Or(ac,z3.And(side[i],fc,a)),q[3]==z3.Or(as_,z3.And(c,fs,a))); st=q
        if i<N-1 and E2[1]: s.add(z3.Not(z3.And(*q)))
    r=check(s,T0-time.time())
    if r!="sat": return r,None
    M=s.model(); t=lambda e:z3.is_true(M.eval(e,model_completion=True)); return r,[(int(t(side[i])),sum(v for b,v in B.items() if t(F[b][i]))) for i in range(N)]
def plain(row,name,n,m,T0):
    """nProbe: every rule on one field written down as it was learned, over the packets of each side in order"""
    lo,hi=RANGE[name]; bits=name in("flags","TOS byte"); mk=(lambda v:z3.BitVec(v,8)) if bits else z3.Int; x={"client":[mk(f"c{i}") for i in range(n)],"server":[mk(f"s{i}") for i in range(m)]}; s=z3.Solver()
    if not bits: s.add(*[z3.And(v>=lo,v<=hi) for L in x.values() for v in L])
    for c,(sd,_,pos,fl,sm) in rules.items():
        if fl!=name: continue
        L=x["client"]+x["server"] if sd=="both sides" else x[sd]; assert pos in("all","but the first") and not(sd=="both sides" and pos!="all"); L=L[1:] if pos=="but the first" else L; v=row[c]
        if not L:
            if not gsolve.matches(gsolve._summary([],sm,BL[c]),v): return "unsat",None
            continue
        assert BL[c] is None
        if v is None or v!=int(v): return "unsat",None
        v=int(v)
        if sm=="OR":
            if not 0<=v<256: return "unsat",None
            q=L[0]
            for y in L[1:]: q=q|y
            s.add(q==v)
        elif sm=="sum": s.add(z3.Sum(L)==v)
        elif sm=="max": s.add(*[y<=v for y in L],z3.Or([y==v for y in L]))
        elif sm in("least not 0","least, 0 = not set"): s.add(*[z3.Or(y==0,y>=v) for y in L],z3.Or([y==v for y in L])) if v else s.add(*[y==0 for y in L])
        elif sm=="first that is not 0": s.add(z3.Or([z3.And(L[i]==v,*[L[j]==0 for j in range(i)]) for i in range(len(L))])) if v else s.add(*[y==0 for y in L])
        else: raise SystemExit(sm)
    r=check(s,T0-time.time())
    if r!="sat": return r,None
    M=s.model(); return r,{k:[M.eval(y,model_completion=True).as_long() for y in L] for k,L in x.items()}
def mixed(n,m):
    """order of the sides: client first, the others mixed in proportion"""
    return [0]+[d for _,d in sorted([((i+.5)/(n-1),0) for i in range(n-1)]+[((i+.5)/m,1) for i in range(m)])]
def nptime(row,n,m,fl,T0):
    """arrival in ms, in order; with every learned time limit (same meaning as breaks_limit of the frozen solver) if that is possible, else without"""
    a,b=row["FLOW_START_MILLISECONDS"],row["FLOW_END_MILLISECONDS"]; O=mixed(n,m); N=n+m
    if a!=int(a) or b!=int(b): return "unsat",None
    for lim in(True,False):
        s=z3.Solver(); t=[z3.Int(f"t{i}") for i in range(N)]; s.add(t[0]==int(a),t[-1]==int(b),*[t[i]<=t[i+1] for i in range(N-1)])
        if lim:
            seen={}; fin=set(); ix=[0,0]
            for i,d in enumerate(O):
                for st,ck,x in LIM:
                    assert st in("always","bothFIN") and ck in("row","other")
                    if i and (st=="always" or len(fin)>1):
                        j=0 if ck=="row" else seen.get(1-d)
                        if j is not None: s.add(t[i]-t[j]<=int(x*1000)-1)
                seen[d]=i; f=fl[("client","server")[d]][ix[d]] if fl else 0; ix[d]+=1
                if f&1: fin.add(d)
        r=check(s,T0-time.time())
        if r=="sat": M=s.model(); return r,[M.eval(y,model_completion=True).as_long() for y in t]
    return r,None
def byz3(row):
    t0=time.time(); end=t0+SEC; n,m=row[NC],row[MC]; late=[]; V={}
    if None in(n,m) or n!=int(n) or m!=int(m) or n<1 or n+m>200: return "IMPOSSIBLE","counts",[],time.time()-t0
    n,m=int(n),int(m); Q=[("flags","")]+[(f,d) for f in("TTL","IP length","window") for d in(("forward","backward") if GO else ("",))]+([] if GO else [("TOS byte","")]+([("time","")] if "FLOW_START_MILLISECONDS" in rules else []))
    todo=[(q,len(Q)-q,f,d) for q,(f,d) in enumerate(Q)]; SEED[0]=0
    while todo:
        q,share,f,d=todo.pop(0); now=time.time()
        if now>=end: late.append((f,d)); continue
        T0=now+(end-now)/share                                             # an even share of what is left; unused time goes on to the next questions
        k=n if d=="forward" else m
        if GO: r,v=goflags(row,n,m,T0) if f=="flags" else moments(row,f,d,k,T0)
        else: r,v=nptime(row,n,m,V.get(("flags","")),T0) if f=="time" else plain(row,f,n,m,T0)
        if r=="unsat": return "IMPOSSIBLE",f"{f} {d}".strip(),[],time.time()-t0
        if r!="sat": late.append((f,d))
        V[f,d]=v
        if not todo and late and end-time.time()>1: todo=[(0,len(late)-i,*x) for i,x in enumerate(late)]; late=[]; SEED[0]+=1      # open questions again with another seed until the time is used
    if late: return "UNDECIDED",", ".join(f"{f} {d}".strip() for f,d in late),[],time.time()-t0
    P=[]; ix=[0,0]; order=[s for s,_ in V["flags",""]] if GO else mixed(n,m)
    for i,s in enumerate(order):
        side=("client","server")[s]; j=ix[s]; ix[s]+=1; g=lambda f:V[f,("forward","backward")[s]][j] if GO else V[f,""][side][j]
        P.append({"side":side,"flags":V["flags",""][i][1] if GO else g("flags"),"us":i*1000 if GO else V.get(("time",""),range(n+m))[i]*1000,"TOS byte":0 if GO else g("TOS byte"),"TTL":g("TTL"),"IP length":g("IP length"),"window":g("window")})
    bad=[c for c in COLS if not gsolve.matches(gsolve.eval_rule(P,rules[c],BL[c]),row[c])]; e=gsolve.ends([(p["side"],p["flags"]) for p in P],E2)
    return ("BUILT" if not bad and e in(None,len(P)-1) else "BUILT, WRONG"),str(bad[:3]),P,time.time()-t0
def one(j):
    i,x=j; a=ours(x["row"]); z=byz3(x["row"]); return dict(n=i,kind=x["kind"],size=x["size"],packets=x["packets"],id=x["id"],ours=a[0],ours_why=a[1],ours_s=a[3],ours_p=a[2],z3=z[0],z3_why=z[1],z3_s=z[3],z3_p=z[2])
if __name__=="__main__":
    J=sorted(enumerate(D["jobs"]),key=lambda j:(j[0]*7919)%len(D["jobs"])); t=time.time(); print("rows",len(J),"load at start",os.getloadavg(),"z3",z3.get_version_string(),flush=True)
    with mp.get_context("fork").Pool(int(sys.argv[3])) as p, open(sys.argv[4],"w") as o:
        for r in p.imap_unordered(one,J): o.write(json.dumps(r)+"\n"); o.flush()
    print("done",round(time.time()-t),"s, load at end",os.getloadavg())
