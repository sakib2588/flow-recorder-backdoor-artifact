"""EXPLORATORY. Which packet quantity gives nProbe's ICMP_IPV4_TYPE in TCP rows? Usable one-row connections of one N7 capture."""
import sys,json,struct,pathlib,collections
N=pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0,str(N/"n7_fresh")); import select7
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
Z,_=select7.pick({cap:(F,T)},10**9); H=collections.Counter(); ex=[]
def behind(P):
    nx=None; out=[]
    for p in P:
        adv=p[4]+((p[5]&2)>>1)+(p[5]&1)
        if nx is not None and adv and (p[1]-nx)&0xffffffff>=1<<31: out.append(p)
        e=(p[1]+adv)&0xffffffff
        if nx is None or (e-nx)&0xffffffff<1<<31: nx=e
    return out
for _,_,k,r in Z:
    P=F[k]; C=[p for p in P if not p[2]]; S=[p for p in P if p[2]]; y=num(r["ICMP_IPV4_TYPE"]); B=behind(C); D=behind(S)
    c={"client repeated IP bytes":sum(p[3] for p in B),"client repeated payload":sum(p[4] for p in B),"server repeated IP bytes":sum(p[3] for p in D),"RETRANSMITTED_IN_BYTES-like count":len(B),"client bytes":sum(p[3] for p in C),"client payload":sum(p[4] for p in C),"server bytes":sum(p[3] for p in S),"packets":len(P),"client packets":len(C),"first client length":C[0][3],"last client length":C[-1][3],"column RETRANSMITTED_IN_PKTS":num(r["RETRANSMITTED_IN_PKTS"])}
    H["rows"]+=1; H["not zero"]+=y!=0
    for q,x in c.items(): H["fits "+q]+=y==x%256; H["fits when not zero "+q]+=y!=0 and y==x%256
    if y and len(P)<12 and len(ex)<4: ex.append([y,num(r["RETRANSMITTED_IN_PKTS"]),num(r["RETRANSMITTED_OUT_PKTS"]),[[p[2],p[3],p[4],p[5]] for p in P]])
print(json.dumps([H,ex]))
