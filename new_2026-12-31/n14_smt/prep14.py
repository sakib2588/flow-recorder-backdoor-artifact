"""prep14.py nprobe|goflows PER : rows for the fair solver test. Real rows are those after the first 3,000 of the N7 order, so no solver test has asked them. Writes jobs_REC.json."""
import sys,json,pathlib,collections,hashlib,math,random
H=pathlib.Path(__file__).resolve().parent; R=H.parent; rec,PER=sys.argv[1],int(sys.argv[2]); ST=((2,10),(11,25),(26,50),(51,100),(101,200)); CAP=(20,21,23,24,26,28); G=random.Random(20261231)
sys.path[:0]=[str(R/"n7_fresh")]; import select7
if rec=="nprobe":
    sys.path[:0]=[str(R/"n6_novelty")]; sys.argv=["n6_invert.py"]; import n6_invert as n6
    b=n6.b; P={}
    for i in CAP:
        C={(n6.ip4(a),x,n6.ip4(c),e):pk for (a,x,c,e),pk in n6.connections(str(R/f"n7_fresh/work/ctu{i}.pcap")).items()}; T=collections.defaultdict(list)
        for r in json.load(open(R/f"n7_fresh/work/np_ctu{i}.json")):
            if int(r["PROTOCOL"])==6 and ":" not in r["IPV4_SRC_ADDR"]: T[n6.key_of(r)].append(r)
        P[f"ctu{i}"]=(C,T)
    Z,_=select7.pick(P,10**9); COLS=list(b.rules); W=[(i,{c:float(b.infer.num(r[c])) for c in COLS}) for i,d,k,r in Z[3000:]]; rules,BL,E2,LIM,RG=b.rules,b.BL,b.E2,b.LIM,b.RG; N,M="IN_PKTS","OUT_PKTS"
else:
    sys.path[:0]=[str(R/"n4_novelty"),str(R/"n3_novelty")]; sys.argv=["x","n14","3000"]; import n7_goflows as n7; n4=n7.n4
    caps=[str(R/f"n7_fresh/work/ctu{i}.pcap") for i in CAP]; n7.H=H; n7.tag="n14"
    P=dict(n7.one(c) for c in caps); Z,_=select7.pick(P,10**9); COLS=[c for c in n4.COLS if "Milliseconds" not in c and "_interPacket" not in c]
    W=[(i,n4.target_row(r,COLS)) for i,d,k,r in Z[3000:]]; rules,BL,E2,LIM,RG=n4.rules,n4.BL,n4.E2,n4.LIM,n4.RG; N,M="apply(packetTotalCount,forward)","apply(packetTotalCount,backward)"
def easy_np(r):
    """simple checks of N8D; True = the row passes"""
    n=r[N]+r[M]; s=r["IN_BYTES"]+r["OUT_BYTES"]; lo,hi=r["SHORTEST_FLOW_PKT"],r["LONGEST_FLOW_PKT"]
    if r["MIN_TTL"]>r["MAX_TTL"] or lo>hi or any(r["TCP_WIN_MIN_"+d]>r["TCP_WIN_MAX_"+d] for d in("IN","OUT")) or int(r["TCP_FLAGS"])!=int(r["CLIENT_TCP_FLAGS"])|int(r["SERVER_TCP_FLAGS"]) or not n*lo<=s<=n*hi: return False
    for d in("IN","OUT"):
        k=r[d+"_PKTS"]
        if k==1 and r["TCP_WIN_MIN_"+d]!=r["TCP_WIN_MAX_"+d] or not k*lo<=r[d+"_BYTES"]<=k*hi: return False
    return r["FLOW_START_MILLISECONDS"]<=r["FLOW_END_MILLISECONDS"] and (n!=2 or s==lo+hi)
J=[]; have={}
for a,z in ST:
    L=sorted((hashlib.md5(("n14"+i).encode()).hexdigest(),i,w) for i,w in W if a<=w[N]+w[M]<=z and w[N]>=2 and w[M]>=1); have[f"{a}-{z}"]=len(L); S=L[:PER]
    for q,(_,i,w) in enumerate(S):
        base=dict(size=f"{a}-{z}",packets=int(w[N]+w[M]),id=i); J.append(dict(base,kind="real",row=w)); f=None
        for t in range(20000):
            f=dict(w)
            if rec=="nprobe":
                o=G.choice(L)[2]; cs=G.sample([c for c in COLS if c not in(N,M) and "MILLISECONDS" not in c],G.choice((1,2,3)))
                for c in cs: f[c]=o[c]
                if f!=w and easy_np(f): break
            elif q%2:
                nm=("ipTotalLength","tcpWindowSize")[q//2%2]; d=("forward","backward")[q//8%2]; c=f"apply({('mean','stdev')[q//4%2]}({nm}),{d})"; f[c]=None if f[c] is None else (f[c]+f[f"apply(max({nm}),{d})"])/2; break
            else:
                o=G.choice(L)[2]; cs=G.sample([c for c in COLS if c not in(N,M)],2)
                for c in cs: f[c]=o[c]
                if f!=w: break
        else: raise SystemExit("no changed row found")
        J.append(dict(base,kind="changed",row=f))
json.dump(dict(rec=rec,rules={c:list(rules[c]) for c in COLS},BL={c:BL.get(c) for c in COLS},E2=list(E2),LIM=LIM,RG=RG,N=N,M=M,jobs=J),open(H/f"jobs_{rec}.json","w")); print(rec,"rows left after the first 3,000",len(W),"in each size",have,"jobs",len(J))
