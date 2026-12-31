"""EXPLORATORY. Is nProbe's TCP_WIN_MIN_x the least window under fairer readings? RST packets out, and window scaling applied (both SYN sides must offer it; SYN windows are never scaled)."""
import sys,json,struct,pathlib,collections
N=pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0,str(N/"n7_fresh")); import select7
cap=sys.argv[1]; d=open(N/f"n7_fresh/work/{cap}.pcap","rb").read(); o=24; F={}; ip=lambda b:".".join(map(str,b))
def scale(t):
    i=0
    while i<len(t):
        if t[i]==0: return None
        if t[i]==1: i+=1; continue
        if i+1>=len(t) or t[i+1]<2: return None
        if t[i]==3 and i+2<len(t): return t[i+2]
        i+=t[i+1]
while o+16<=len(d):
    s,u,n,_=struct.unpack("<IIII",d[o:o+16]); r=d[o+16:o+16+n]; o+=16+n
    if r[12:14]!=b"\x08\0" or r[23]!=6: continue
    h=14+(r[14]&15)*4; sp,dp,sq=struct.unpack("!HHI",r[h:h+8]); a,c=ip(r[26:30]),ip(r[30:34]); k,rev=(a,sp,c,dp),(c,dp,a,sp); f=r[h+13]
    v=(struct.unpack("!H",r[h+14:h+16])[0],f,scale(r[h+20:h+(r[h+12]>>4)*4]) if f&2 else None)
    if rev in F: F[rev].append((s+u/1e6,sq,1)+v)
    else: F.setdefault(k,[]).append((s+u/1e6,sq,0)+v)
num=lambda x:int(float(x)); T=collections.defaultdict(list)
for r in json.load(open(N/f"n7_fresh/work/np_{cap}.json")):
    if num(r["PROTOCOL"])==6 and ":" not in r["IPV4_SRC_ADDR"]: T[r["IPV4_SRC_ADDR"],num(r["L4_SRC_PORT"]),r["IPV4_DST_ADDR"],num(r["L4_DST_PORT"])].append(r)
Z,_=select7.pick({cap:(F,T)},10**9); H=collections.Counter()
for _,_,k,r in Z:
    P=F[k]; sc=[next((p[5] for p in P if p[2]==s and p[4]&2),None) for s in(0,1)]; on=None not in sc
    for s,c in((0,"IN"),(1,"OUT")):
        L=[p for p in P if p[2]==s]
        if not L: continue
        v=num(r["TCP_WIN_MIN_"+c]); H[c+" sides"]+=1; H[c+" scaling agreed"]+=on; b=lambda p:p[3] if p[4]&2 or not on else p[3]<<min(sc[s],14)
        nr=[p for p in L if not p[4]&4]; g=lambda X,f,z=0:min([f(p) for p in X if f(p) or z] or [0]); raw=lambda p:p[3]
        H[c+" raw, all"]+=v!=g(L,raw,1); H[c+" raw, not zero"]+=v!=g(L,raw); H[c+" raw, no RST"]+=v!=g(nr,raw,1); H[c+" bytes, all"]+=v!=g(L,b,1); H[c+" bytes, no RST"]+=v!=g(nr,b,1); H[c+" bytes, no RST, not zero"]+=v!=g(nr,b)
        m=num(r["TCP_WIN_MAX_"+c]); H[c+" greatest is not raw"]+=m!=max(map(raw,L)); H[c+" greatest is not bytes"]+=m!=max(map(b,L)); H[c+" greatest bytes over 65535"]+=max(map(b,L))>65535
print(json.dumps(H))
