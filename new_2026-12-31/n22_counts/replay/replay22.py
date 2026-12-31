"""replay14.py write|score nprobe|goflows FILE.jsonl : both solvers' packet lists as one capture, and the recorder's rows against the asked columns."""
import sys,json,struct,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; mode,rec,f=sys.argv[1:4]; sys.path[:0]=[str(H.parent.parent/"auto/r3"),str(H/"solver"),str(H.parent.parent/"n3_novelty")]; import probe3,gsolve
D=json.load(open(H/f"jobs_{rec}.json")); COLS=list(D["rules"]); L=[]
for r in map(json.loads,open(f)):
    for s in("ours","z3"):
        if r[s]=="BUILT": L.append((r["n"],s,r["kind"],r["size"],r[s+"_p"]))
L.sort(key=lambda x:x[:2]); pc=H/f"work/n14_{rec}.pcap"
if mode=="write":
    F=[]
    for k,(n,s,_,_,P) in enumerate(L):
        q=[1000,5000]
        for j,p in enumerate(P):
            d=int(p["side"]=="server"); fl=p["flags"]; x=dict(seq=q[d],ack=q[1-d] if fl&16 else 0,fl=fl,win=p["window"],pay=p["IP length"]-40,tos=p["TOS byte"],id=j+1,ttl=p["TTL"]); q[d]+=x["pay"]+bool(fl&3)
            a=("10.1.0.1","10.2.0.1",10000+k,5555); F.append((p["us"],k,j,probe3.frame(x,*(a if not d else (a[1],a[0],a[3],a[2])))))
    F.sort(key=lambda x:x[:3])
    with open(pc,"wb") as w: w.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); [w.write(struct.pack("<IIII",u//10**6,u%10**6,len(b),len(b))+b) for u,_,_,b in F]
    print(rec,"lists",len(L),"packets",len(F)); raise SystemExit
if rec=="nprobe": R=json.load(open(H/"work/np_n14_nprobe.json")); port=lambda r:int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"])
else:
    from record_goflows import record; R=record(pc,H/"work/go_reb"); port=lambda r:int(r["sourceTransportPort"]) if r["sourceTransportPort"]!="5555" else int(r["destinationTransportPort"])
T=collections.defaultdict(list); [T[port(r)].append(r) for r in R]; C=collections.Counter(); why=collections.Counter()
def num(v):
    try: v=float(v); return None if v!=v else v
    except (TypeError,ValueError): return None
for k,(n,s,kind,size,_) in enumerate(L):
    g=T.get(10000+k,[]); w=D["jobs"][n]["row"]; bad=[f"{len(g)} rows"] if len(g)!=1 else [c for c in COLS if not gsolve.matches(num(g[0][c]),w[c])]; C[s,kind,size,not bad]+=1; [why.update([(s,b)]) for b in bad[:4]]
res=dict(recorder=rec,columns=len(COLS),lists=len(L),table=[[*k,v] for k,v in sorted(C.items())],sums={s:[sum(v for k,v in C.items() if k[0]==s and k[3]),sum(v for k,v in C.items() if k[0]==s)] for s in("ours","z3")},misses=[[*k,v] for k,v in why.most_common(12)]); json.dump(res,open(H/f"replay_{rec}.json","w"),indent=1); print(json.dumps(res["sums"]),res["misses"])
