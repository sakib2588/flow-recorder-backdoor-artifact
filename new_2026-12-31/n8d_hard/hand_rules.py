"""EXPLORATORY. Do the N6 hand rules for the two repeat counts hold on real packets? Uses n6lib.retransmission_counts itself. Which packet quantity gives nProbe's ICMP_IPV4_TYPE in TCP rows? Usable one-row connections of one N7 capture."""
import sys,json,struct,pathlib,collections
N=pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0,str(N/"n7_fresh")); import select7; sys.path.insert(0,str(N/'n6_novelty')); import n6lib
cap=sys.argv[1]; d=open(N/f"n7_fresh/work/{cap}.pcap","rb").read(); o=24; F={}; ip=lambda b:".".join(map(str,b))
while o+16<=len(d):
    s,u,n,_=struct.unpack("<IIII",d[o:o+16]); r=d[o+16:o+16+n]; o+=16+n
    if r[12:14]!=b"\x08\0" or r[23]!=6: continue
    h=14+(r[14]&15)*4; sp,dp,sq=struct.unpack("!HHI",r[h:h+8]); a,c=ip(r[26:30]),ip(r[30:34]); k,rev=(a,sp,c,dp),(c,dp,a,sp); L=struct.unpack("!H",r[16:18])[0]
    v=(s+u/1e6,sq,0,L,L-(r[14]&15)*4-(r[h+12]>>4)*4,r[h+13])
    if rev in F: F[rev].append(v[:2]+(1,)+v[3:])
    else: F.setdefault(k,[]).append(v)
num=lambda x:int(float(x)); T=collections.defaultdict(list)
for r in json.load(open(N/f"n7_fresh/work/np_{cap}.json")):
    if num(r["PROTOCOL"])==6 and ":" not in r["IPV4_SRC_ADDR"]: T[r["IPV4_SRC_ADDR"],num(r["L4_SRC_PORT"]),r["IPV4_DST_ADDR"],num(r["L4_DST_PORT"])].append(r)
Z,_=select7.pick({cap:(F,T)},10**9); H=collections.Counter(); ty=None
for _,_,k,r in Z:
    Q=[{"us":i,"side":"server" if p[2] else "client","payload":p[4],"flags":p[5],"seq":p[1]} for i,p in enumerate(F[k])]; H["rows"]+=1
    for s,c in(("client","IN"),("server","OUT")):
        a=n6lib.retransmission_counts(Q,s); ty=str(a)[:80]; n=num(r["RETRANSMITTED_"+c+"_PKTS"]); H[s+" column not zero"]+=n!=0
        for nm,x in (a.items() if isinstance(a,dict) else zip(("behind","repeated"),a)): H[f"{s} {nm} holds"]+=x==n; H[f"{s} {nm} holds, column not zero"]+=n!=0 and x==n
print(json.dumps([H,ty]))
