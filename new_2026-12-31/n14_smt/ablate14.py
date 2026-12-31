"""ablate14.py write|read : z3 lists that nProbe split, one property changed at a time. Exploratory."""
import sys,json,struct,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; sys.path[:0]=[str(H.parent/"auto/r3")]; import probe3
A={r["n"]:r for r in map(json.loads,open(H/"out/np_margin.jsonl"))}; R=json.load(open(H/"work/np_n14_nprobe.json")); T=collections.defaultdict(list)
port=lambda r:int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"]); L=sorted([(n,s) for n,r in A.items() for s in("ours","z3") if r[s]=="BUILT"]); [T[port(r)].append(r) for r in R]
S=[n for k,(n,s) in enumerate(L) if s=="z3" and len(T[10000+k])>1]
def even(P): a,b=P[0]["us"],P[-1]["us"]; return [dict(p,us=a+(b-a)*i//(len(P)-1)) for i,p in enumerate(P)]
def flags(P,f): return [dict(p,flags=f(i,p,len(P))) for i,p in enumerate(P)]
V={"as z3 gave it":lambda P:P,"even times":even,"all flags ACK":lambda P:flags(P,lambda i,p,N:16),"no FIN":lambda P:flags(P,lambda i,p,N:p["flags"]&~1),"no RST":lambda P:flags(P,lambda i,p,N:p["flags"]&~4),"no FIN, no RST":lambda P:flags(P,lambda i,p,N:p["flags"]&~5),"no SYN after the first":lambda P:flags(P,lambda i,p,N:p["flags"]&~2 if i else p["flags"]),"ACK set on all":lambda P:flags(P,lambda i,p,N:p["flags"]|16),"length 40 to 100":lambda P:[dict(p,**{"IP length":min(100,p["IP length"])}) for p in P]}
C=[(n,v) for n in S for v in V]
if sys.argv[1]=="write":
    F=[]
    for k,(n,v) in enumerate(C):
        q=[1000,5000]; P=V[v](A[n]["z3_p"])
        for j,p in enumerate(P):
            d=int(p["side"]=="server"); fl=p["flags"]; x=dict(seq=q[d],ack=q[1-d] if fl&16 else 0,fl=fl,win=p["window"],pay=p["IP length"]-40,tos=p["TOS byte"],id=j+1,ttl=p["TTL"]); q[d]+=x["pay"]+bool(fl&3); a=("10.1.0.1","10.2.0.1",10000+k,5555); F.append((p["us"],k,j,probe3.frame(x,*(a if not d else (a[1],a[0],a[3],a[2])))))
    F.sort(key=lambda x:x[:3])
    with open(H/"work/n14_abl.pcap","wb") as w: w.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); [w.write(struct.pack("<IIII",u//10**6,u%10**6,len(b),len(b))+b) for u,_,_,b in F]
    print("split lists",len(S),"connections",len(C)); raise SystemExit
U=collections.defaultdict(list); [U[port(r)].append(r) for r in json.load(open(H/"work/np_n14_abl.json"))]; c=collections.Counter((v,len(U[10000+k])) for k,(n,v) in enumerate(C))
for v in V: print(f"{v:24}",{m:x for (w,m),x in sorted(c.items()) if w==v})
n=S[0]; P=A[n]["z3_p"]; print([(p["side"][0],p["flags"],round((p["us"]-P[0]["us"])/1e6,1),p["IP length"]) for p in P][:40])
