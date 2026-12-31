"""EXPLORATORY, third step: variants of which client packets count as repeats, chosen on ctu20 only. Which packet quantity gives nProbe's ICMP_IPV4_TYPE in TCP rows? Usable one-row connections of one N7 capture."""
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
V={"A behind with data":lambda b,g,adv,ln,s1,s2,pv:b and adv>0,
"B A, but gap 1 only if same start and advance seen":lambda b,g,adv,ln,s1,s2,pv:b and ((adv>0 and g!=1) or (g==1 and s1)),
"C behind any, gap 1 only if same start and advance seen":lambda b,g,adv,ln,s1,s2,pv:b and (g!=1 or s1),
"D gap 1 only if same as previous packet":lambda b,g,adv,ln,s1,s2,pv:b and ((adv>0 and g!=1) or (g==1 and pv)),
"E B, only with data":lambda b,g,adv,ln,s1,s2,pv:b and adv>0 and (g!=1 or s1),
"F D, only with data":lambda b,g,adv,ln,s1,s2,pv:b and adv>0 and (g!=1 or pv),
"G gap 1 only if any start seen as gap 1 before":lambda b,g,adv,ln,s1,s2,pv:b and ((adv>0 and g!=1) or (g==1 and s2)),
"H gap 1 never":lambda b,g,adv,ln,s1,s2,pv:b and adv>0 and g!=1}
def rep(P,f):
    nx=None; out=[]; seen=set(); g1=set(); last=None
    for p in P:
        adv=p[4]+((p[5]&2)>>1)+(p[5]&1); e=(p[1]+adv)&0xffffffff; b=False; g=0
        if nx is not None: g=(nx-p[1])&0xffffffff; b=0<g<1<<31
        if f(b,g,adv,p[4],(p[1],adv) in seen,p[1] in g1,last==(p[1],adv)): out.append(p)
        if b and g==1: g1.add(p[1])
        if nx is None or 0<(e-nx)&0xffffffff<1<<31: nx=e
        seen.add((p[1],adv)); last=(p[1],adv)
    return out
for _,_,k,r in Z:
    P=F[k]; H["rows"]+=1
    for s,cnt in((0,"RETRANSMITTED_IN_PKTS"),(1,"RETRANSMITTED_OUT_PKTS")):
        L=[p for p in P if p[2]==s]; n=num(r[cnt])
        for m,f in V.items():
            B=rep(L,f); a=len(B)==n; H[m+(" | client count" if not s else " | server count")]+=a
            if not s:
                y=num(r["ICMP_IPV4_TYPE"])==sum(p[3] for p in B)%256; H[m+" | byte"]+=y
                if m[0]=="B" and not y and len(L)<16 and len(ex)<3: ex.append([len(B),n,sum(p[3] for p in B),num(r["ICMP_IPV4_TYPE"]),[[p[1]-L[0][1],p[3],p[4],p[5]] for p in L]])
print(json.dumps([H,ex]))
