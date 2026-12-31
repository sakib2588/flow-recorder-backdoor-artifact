"""EXPLORATORY. Real traffic of N7 (new network): how often does an nProbe column differ from what its name says, over all usable one-row connections? No solver, no replay."""
import sys,json,struct,pathlib,collections
N=pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0,str(N/"n7_fresh")); import select7
cap=sys.argv[1]; d=open(N/f"n7_fresh/work/{cap}.pcap","rb").read(); o=24; F={}; ip=lambda b:".".join(map(str,b))
while o+16<=len(d):
    s,u,n,_=struct.unpack("<IIII",d[o:o+16]); r=d[o+16:o+16+n]; o+=16+n
    if r[12:14]!=b"\x08\0" or r[23]!=6: continue
    h=14+(r[14]&15)*4; sp,dp,sq=struct.unpack("!HHI",r[h:h+8]); a,c=ip(r[26:30]),ip(r[30:34]); k,rev=(a,sp,c,dp),(c,dp,a,sp); w=struct.unpack("!H",r[h+14:h+16])[0] if len(r)>=h+16 else None
    if rev in F: F[rev].append((s+u/1e6,sq,1,r[22],w))
    else: F.setdefault(k,[]).append((s+u/1e6,sq,0,r[22],w))
num=lambda x:int(float(x)); T=collections.defaultdict(list)
for r in json.load(open(N/f"n7_fresh/work/np_{cap}.json")):
    if num(r["PROTOCOL"])==6 and ":" not in r["IPV4_SRC_ADDR"]: T[r["IPV4_SRC_ADDR"],num(r["L4_SRC_PORT"]),r["IPV4_DST_ADDR"],num(r["L4_DST_PORT"])].append(r)
Z,c=select7.pick({cap:(F,T)},10**9); A=collections.Counter(rows=len(Z))
for _,_,k,r in Z:
    P=F[k]; C=[p for p in P if not p[2]]; S=[p for p in P if p[2]]
    if any(p[4] is None for p in P): A["cut header, skipped"]+=1; continue
    A["judged"]+=1; al=[p[3] for p in P]; ct=[p[3] for p in C]; rest=[x for x in ct[1:] if x] or [0]
    mn,mx=num(r["MIN_TTL"]),num(r["MAX_TTL"]); A["ttl not range of all packets"]+=(mn,mx)!=(min(al),max(al)); A["ttl not range of client packets"]+=(mn,mx)!=(min(ct),max(ct)); A["ttl zero"]+=mx==0; A["ttl follows learned rule"]+=(mn,mx)==(min(rest),max(ct[1:] or [0]))
    for s,L in(("IN",C),("OUT",S)):
        if not L: continue
        w=[p[4] for p in L]; v=num(r["TCP_WIN_MIN_"+s]); f=next((x for x in w if x),0); A[s+" sides"]+=1; A[s+" least window is not the least"]+=v!=min(w); A[s+" not even the least non-zero"]+=v!=min([x for x in w if x] or [0]); A[s+" follows learned rule"]+=v==f
        A[s+" greatest window wrong"]+=num(r["TCP_WIN_MAX_"+s])!=max(w)
print(json.dumps(A))
