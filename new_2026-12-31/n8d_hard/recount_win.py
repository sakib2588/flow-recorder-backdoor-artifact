"""Own recount by a second count: the least client window of the packets against TCP_WIN_MIN_IN. Own pcap reader, joined on the 5-tuple; only connections nProbe wrote as one row, client = first sender."""
import struct,json,sys,collections,socket
N="./n7_fresh/work/"; T=collections.Counter()
c=sys.argv[1]; d=open(N+c+".pcap","rb").read(); o=24; F={}
while o<len(d):
    n=struct.unpack_from("<I",d,o+8)[0]; p=d[o+16:o+16+n]; o+=16+n
    if len(p)<34 or p[12:14]!=b"\x08\x00" or p[23]!=6: continue
    t=14+4*(p[14]&15)
    if len(p)<t+16: continue
    a=(socket.inet_ntoa(p[26:30]),int.from_bytes(p[t:t+2],"big")); b=(socket.inet_ntoa(p[30:34]),int.from_bytes(p[t+2:t+4],"big")); w=int.from_bytes(p[t+14:t+16],"big")
    k=frozenset((a,b)); e=F.setdefault(k,[a,[],0]); e[2]+=1
    if a==e[0]: e[1].append(w)
R=collections.defaultdict(list)
for r in json.load(open(N+f"np_{c}.json")):
    if int(float(r["PROTOCOL"]))==6: R[frozenset(((r["IPV4_SRC_ADDR"],int(float(r["L4_SRC_PORT"]))),(r["IPV4_DST_ADDR"],int(float(r["L4_DST_PORT"])))))].append(r)
for k,(a,w,n) in F.items():
    g=R.get(k,[])
    if len(g)!=1 or not 2<=n<=200 or g[0]["IPV4_SRC_ADDR"]!=a[0] or int(float(g[0]["L4_SRC_PORT"]))!=a[1]: continue
    v=int(float(g[0]["TCP_WIN_MIN_IN"])); T["rows"]+=1; T["not least"]+=v!=min(w); T["not least, no zero window involved"]+=v!=min(w) and min(w)>0; T["first not 0"]+=v==next((x for x in w if x),0)
print(c,dict(T))
