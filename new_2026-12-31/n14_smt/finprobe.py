"""finprobe.py write|read : one packet every 3 s, one early FIN or RST; when does nProbe cut the row? Exploratory, after the split of z3's lists was seen."""
import sys,json,struct,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; sys.path[:0]=[str(H.parent/"auto/r3")]; import probe3
K=[(kind,tf,D) for kind in("none","client FIN","server FIN","both FIN","client RST","server RST") for tf in(0,21,42) for D in(48,54,57,60,63,66,72,84,96,102,108)]
if sys.argv[1]=="write":
    F=[]
    for k,(kind,tf,D) in enumerate(K):
        q=[1000,5000]; T=list(range(0,D+1,3)); base=1700000000*10**6+k*1000
        for j,t in enumerate(T):
            d=j%2; fl=16
            if j==0: fl=2
            if kind!="none":
                a,b=kind.split(); 
                hit={"client":[tf//3 if tf//3%2==0 else tf//3+1],"server":[tf//3 if tf//3%2 else tf//3+1],"both":[tf//3,tf//3+1]}[a]
                if j in hit: fl|=1 if b=="FIN" else 4
            x=dict(seq=q[d],ack=q[1-d] if fl&16 else 0,fl=fl,win=1000,pay=10,tos=0,id=j+1,ttl=64); q[d]+=10+bool(fl&3); a=("10.1.0.1","10.2.0.1",20000+k,5555); F.append((base+t*10**6,k,j,probe3.frame(x,*(a if not d else (a[1],a[0],a[3],a[2])))))
    F.sort(key=lambda x:x[:3])
    with open(H/"work/n14_fin.pcap","wb") as w: w.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); [w.write(struct.pack("<IIII",u//10**6,u%10**6,len(b),len(b))+b) for u,_,_,b in F]
    print(len(K),"connections",len(F),"packets"); raise SystemExit
T=collections.defaultdict(list)
for r in json.load(open(H/"work/np_n14_fin.json")): T[int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"])].append(r)
o={}
for k,(kind,tf,D) in enumerate(K):
    g=sorted(T[20000+k],key=lambda x:int(x["FLOW_START_MILLISECONDS"])); o.setdefault((kind,tf),[]).append((D,len(g),None if len(g)<2 else round(int(g[1]["FLOW_START_MILLISECONDS"])/1000-1700000000-k/1000)))
for k,v in o.items(): print(f"{k[0]:11} flag at about {k[1]:2} s | one row up to",max((d for d,n,_ in v if n==1),default=None),"s | cut from",min((d for d,n,_ in v if n>1),default=None),"s | second row opens at",sorted({c for _,_,c in v if c is not None}),"| rows",[n for _,n,_ in v])
json.dump([[*k,v] for k,v in o.items()],open(H/"finprobe.json","w"))
