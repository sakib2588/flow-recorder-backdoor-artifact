"""EXPLORATORY, second look at the misses. Which packet quantity gives nProbe's ICMP_IPV4_TYPE in TCP rows? Usable one-row connections of one N7 capture."""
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
def rep(P,m):
    nx=None; out=[]; seen=set()
    for p in P:
        fl=((p[5]&2)>>1)+(p[5]&1); adv=p[4]+fl; e=(p[1]+adv)&0xffffffff; hit=False
        if nx is not None:
            d=(p[1]-nx)&0xffffffff; back=d>=1<<31
            if m=="behind": hit=back and adv>0
            if m=="behind any": hit=back
            if m=="behind, keepalive too": hit=back and (adv>0)
            if m=="same start+len": hit=adv>0 and (p[1],p[4]) in seen
            if m=="start below next, last seen next": hit=back and adv>0
        if m=="start below next, last seen next":
            if adv: nx=e
        elif nx is None or (e-nx)&0xffffffff<1<<31: nx=e
        if adv: seen.add((p[1],p[4]))
        if hit: out.append(p)
    return out
M=("behind","behind any","same start+len","start below next, last seen next")
for _,_,k,r in Z:
    P=F[k]; C=[p for p in P if not p[2]]; y=num(r["ICMP_IPV4_TYPE"]); n=num(r["RETRANSMITTED_IN_PKTS"]); H["rows"]+=1; H["not zero"]+=y!=0
    good=False
    for m in M:
        B=rep(C,m); a=len(B)==n; b=sum(p[3] for p in B)%256==y; H[m+": count"]+=a; H[m+": byte"]+=b; H[m+": both"]+=a and b; H[m+": count right, byte wrong"]+=a and not b
        if m=="behind": good=b; q=(len(B),n,sum(p[3] for p in B),y,a)
    H["count column 0 but byte not"]+=n==0 and y!=0
    if not good and len(C)<16 and len(ex)<5: ex.append([q,[[p[1]-C[0][1],p[3],p[4],p[5]] for p in C]])
print(json.dumps([H,ex]))
