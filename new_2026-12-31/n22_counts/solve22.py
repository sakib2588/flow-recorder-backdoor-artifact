"""solve22.py JOBS.json SECONDS WORKERS OUT.jsonl : z3 alone, with forms that use counts of equal values before the encodings of N14."""
import sys,json,time,math,os,pathlib,multiprocessing as mp
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent.parent/"n14_smt"))
import solve14 as S,z3
old=S.moments; MIX=(('free',4,'QF_BV',.25),('free',6,'QF_FD',.2),('free',8,'QF_BV',.2),('free',4,'QF_FD',.15),('counts',4,0,.1),('free',6,'QF_BV',.1))
def counts(X,k,s0,ql,qh,D,sec):
    """D values 0 = v0 <= .. <= X with counts that add to k; the sum is s0 and the sum of squares lies in ql..qh"""
    B=max(1,X.bit_length()); K=k.bit_length(); W=2*B+K+2; s=z3.SolverFor("QF_FD"); v=[z3.BitVec(f"v{j}",B) for j in range(D)]; c=[z3.BitVec(f"c{j}",K) for j in range(D)]
    V=[z3.ZeroExt(W-B,x) for x in v]; C=[z3.ZeroExt(W-K,x) for x in c]; add=lambda L:sum(L[1:],L[0])
    s.add(v[0]==0,v[-1]==X,z3.UGE(c[0],1),z3.UGE(c[-1],1),*[z3.ULE(x,k) for x in c],*[z3.ULE(v[j],v[j+1]) for j in range(D-1)],add(C)==k,add([p*q for p,q in zip(C,V)])==s0)
    q=add([p*x*x for p,x in zip(C,V)]); s.add(z3.UGE(q,ql),z3.ULE(q,qh))
    if S.check(s,sec)!="sat": return None
    M=s.model(); g=lambda e:M.eval(e,model_completion=True).as_long(); return [g(x) for x,n in zip(v,c) for _ in range(g(n))]
def free(X,k,s0,ql,qh,F,logic,sec):
    """F free values; the other k-F packets sit at the least, the mean or the greatest value, in unknown numbers"""
    F=min(F,k-2); m=s0//k; B=max(1,X.bit_length()); K=k.bit_length(); W=2*B+K+2; s=z3.SolverFor(logic); E=lambda e,w:z3.ZeroExt(W-w,e)
    x=[z3.BitVec(f"x{i}",B) for i in range(F)]; n=[z3.BitVec(f"n{i}",K) for i in range(3)]; V=[E(e,B) for e in x]; N=[E(e,K) for e in n]
    s.add(*[z3.ULE(e,X) for e in x],*[z3.ULE(x[i],x[i+1]) for i in range(F-1)],*[z3.ULE(e,k) for e in n],z3.UGE(n[0],1),z3.UGE(n[2],1),N[0]+N[1]+N[2]==k-F)
    s.add(sum(V,N[1]*m+N[2]*X)==s0); q=sum((v*v for v in V),N[1]*(m*m)+N[2]*(X*X)); s.add(z3.UGE(q,ql),z3.ULE(q,qh))
    if S.check(s,sec)!="sat": return None
    M=s.model(); g=lambda e:M.eval(e,model_completion=True).as_long(); return sorted([g(e) for e in x]+[0]*g(n[0])+[m]*g(n[1])+[X]*g(n[2]))
def moments(row,name,d,k,T0):
    f={"TTL":"ipTTL","IP length":"ipTotalLength","window":"tcpWindowSize"}[name]; g=lambda s:row[f"apply({s}({f}),{d})"]; mn,mx,me,sd=g("min"),g("max"),g("mean"),g("stdev"); lo,hi=S.RANGE[name]; tol=S.tol
    if k>3 and None not in(mn,mx,me,sd) and mn==int(mn) and mx==int(mx) and lo<=mn<mx<=hi:
        mn,mx=int(mn),int(mx); X=mx-mn; a,b=math.ceil(k*(me-tol(me))),math.floor(k*(me+tol(me)))
        if name=="IP length": o=row[f"apply(octetTotalCount,{d})"]; a,b=max(a,math.ceil(o-tol(o))),min(b,math.floor(o+tol(o)))
        p=(k-1)*k; vl,vh=math.ceil(max(0.,sd-tol(sd))**2*p),math.floor((sd+tol(sd))**2*p); T=[]
        for s in range(a-k*mn,b-k*mn+1):
            ql,qh=-((-(vl+s*s))//k),(vh+s*s)//k
            if ql<=qh and X<=s<=(k-1)*X: T.append((s,ql,qh))
        t1=time.time(); avail=max(0,T0-t1)*.8
        for how,D,logic,w in MIX:                       # a fixed share for each form, split evenly over the possible sums
            for s,ql,qh in T:
                left=min(avail*w/len(T),T0-time.time())
                if left<=0: break
                r=counts(X,k,s,ql,qh,D,left) if how=="counts" else free(X,k,s,ql,qh,D,logic,left)
                if r: return "sat",[mn+x for x in r]
    return old(row,name,d,k,T0)
S.moments=moments
def one(j):
    i,x=j; z=S.byz3(x["row"]); return dict(n=i,kind=x["kind"],size=x["size"],packets=x["packets"],id=x["id"],z3=z[0],z3_why=z[1],z3_s=z[3],z3_p=z[2])
if __name__=="__main__":
    J=sorted(enumerate(S.D["jobs"]),key=lambda j:(j[0]*7919)%len(S.D["jobs"])); t=time.time(); print("rows",len(J),"load",os.getloadavg(),"z3",z3.get_version_string(),flush=True)
    with mp.get_context("fork").Pool(int(sys.argv[3])) as p, open(sys.argv[4],"w") as o:
        for r in p.imap_unordered(one,J): o.write(json.dumps(r)+"\n"); o.flush()
    print("done",round(time.time()-t),"s")
