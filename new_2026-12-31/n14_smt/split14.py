"""split14.py : where nProbe cuts z3's lists. Reads the two rows of each split list and finds the packet that opens the second one."""
import json,collections,pathlib
R=json.load(open("work/np_n14_nprobe.json")); L=[]
for r in map(json.loads,open("out/np.jsonl")):
    for s in("ours","z3"):
        if r[s]=="BUILT": L.append((r["n"],s,r))
L.sort(key=lambda x:x[:2]); T=collections.defaultdict(list)
for r in R: T[int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"])].append(r)
C=collections.Counter(); G=collections.Counter(); ex=[]; fin=collections.Counter()
nm=lambda f:"+".join(n for b,n in((2,"SYN"),(1,"FIN"),(4,"RST"),(16,"ACK"),(8,"PSH")) if f&b) or "none"
for k,(n,s,r) in enumerate(L):
    P=r[s+"_p"]; g=T[10000+k]
    fo=lambda q:any(a["flags"]&5 and b["flags"]&2 for i,a in enumerate(q) for b in q[i+1:])      # a FIN or RST before a later SYN
    if s=="z3": fin[fo(P),len(g)>1]+=1
    else: fin["ours",fo(P),len(g)>1]+=1
    if len(g)<2: continue
    c=sorted(g,key=lambda x:int(x["FLOW_START_MILLISECONDS"])); t=int(c[1]["FLOW_START_MILLISECONDS"]); m=int(c[0]["IN_PKTS"])+int(c[0]["OUT_PKTS"]); q=P[m] if m<len(P) else None; gap=(P[m]["us"]-P[m-1]["us"])/1e6
    before=0
    for p in P[:m]: before|=p["flags"]
    C[("cut at SYN" if q["flags"]&2 else "cut at other")+(" after FIN/RST" if before&5 else " no FIN/RST before"),"gap>9 s" if gap>9 else "gap small"]+=1; ex.append((len(P),m,nm(q["flags"]),nm(before),round(gap,2),t))
print(C); print("(FIN or RST before a later SYN, split):",dict(fin)); print(ex[:8])
