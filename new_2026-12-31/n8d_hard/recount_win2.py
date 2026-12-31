"""Lead's own recount: least client window against TCP_WIN_MIN_IN, raw or in bytes (window scaling), with or without RST packets. Own pcap reader."""
import struct,json,sys,collections,socket
N="./n7_fresh/work/"; T=collections.Counter(); c=sys.argv[1]; d=open(N+c+".pcap","rb").read(); o=24; F={}
def ws(p,t):
    e=min(len(p),t+4*(p[t+12]>>4)); i=t+20
    while i<e:
        k=p[i]
        if k==0: return None
        if k==1: i+=1; continue
        if i+1>=e or p[i+1]<2: return None
        if k==3 and i+2<e: return min(p[i+2],14)
        i+=p[i+1]
while o<len(d):
    n=struct.unpack_from("<I",d,o+8)[0]; p=d[o+16:o+16+n]; o+=16+n
    if len(p)<34 or p[12:14]!=b"\x08\x00" or p[23]!=6: continue
    t=14+4*(p[14]&15)
    if len(p)<t+20: continue
    a=(socket.inet_ntoa(p[26:30]),int.from_bytes(p[t:t+2],"big")); b=(socket.inet_ntoa(p[30:34]),int.from_bytes(p[t+2:t+4],"big")); k=frozenset((a,b)); e=F.setdefault(k,[a,[]]); f=p[t+13]
    e[1].append((a==e[0],int.from_bytes(p[t+14:t+16],"big"),f,ws(p,t) if f&2 else None))
R=collections.defaultdict(list)
for r in json.load(open(N+f"np_{c}.json")):
    if int(float(r["PROTOCOL"]))==6: R[frozenset(((r["IPV4_SRC_ADDR"],int(float(r["L4_SRC_PORT"]))),(r["IPV4_DST_ADDR"],int(float(r["L4_DST_PORT"])))))].append(r)
for k,(a,P) in F.items():
    g=R.get(k,[])
    if len(g)!=1 or not 2<=len(P)<=200 or g[0]["IPV4_SRC_ADDR"]!=a[0] or int(float(g[0]["L4_SRC_PORT"]))!=a[1]: continue
    T["rows"]+=1
    for s,col in((True,"IN"),(False,"OUT")):
        Q=[p for p in P if p[0]==s]
        if not Q: continue
        v=int(float(g[0]["TCP_WIN_MIN_"+col])); T[col,"sides"]+=1
        mine=[p[3] for p in Q if p[2]&2]; other=[p[3] for p in P if p[0]!=s and p[2]&2]; sc=mine[0] if mine and mine[0] is not None and other and other[0] is not None else 0
        by=lambda L:[p[1]<<(0 if p[2]&2 else sc) for p in L]; X=[p for p in Q if not p[2]&4]
        T[col,"raw, all"]+=v!=min(p[1] for p in Q); T[col,"bytes, all"]+=v!=min(by(Q))
        if X: T[col,"raw, no RST"]+=v!=min(p[1] for p in X); T[col,"bytes, no RST"]+=v!=min(by(X))
        else: T[col,"only RST"]+=1
        if mine: T[col,"has SYN"]+=1; T[col,"equals SYN window"]+=v==next(p[1] for p in Q if p[2]&2)
print(json.dumps({str(k):v for k,v in T.items()}))
