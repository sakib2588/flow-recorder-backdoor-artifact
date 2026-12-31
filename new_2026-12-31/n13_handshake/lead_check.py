"""Lead's own check: go-flows CSV of the handshake capture against the original go-flows CSV, own comparison on the 48 learned columns; opening taken from the capture itself."""
import csv,json,struct,collections,glob,hashlib,pathlib,sys
H=pathlib.Path(__file__).resolve().parent; W=H.parent/"n7_fresh/work"
def read(p):
    D=open(p,"rb").read(); o=24; F=collections.OrderedDict()
    while o+16<=len(D):
        s,u,n,_=struct.unpack_from("<IIII",D,o); r=D[o+16:o+16+n]; o+=16+n; h=14+(r[14]&15)*4; a,b,q,k=struct.unpack_from("!HHII",r,h); ip=lambda x:".".join(map(str,x)); K=(ip(r[26:30]),a,ip(r[30:34]),b); V=(K[2],b,K[0],a); sd=V in F
        F.setdefault(V if sd else K,[]).append((s+u/1e6,q,k,sd,r[h+13],struct.unpack_from("!H",r,16)[0]-(r[14]&15)*4-(r[h+12]>>4)*4))
    return F
def hs(P): return len(P)>2 and P[0][4]&0x17==2 and not P[0][3] and P[1][4]&0x17==18 and P[1][3] and P[1][2]==(P[0][1]+1)%2**32 and P[2][4]&0x17==16 and not P[2][3] and P[2][2]==(P[1][1]+1)%2**32
key=lambda r:(r["sourceIPAddress"],int(r["sourceTransportPort"]),r["destinationIPAddress"],int(r["destinationTransportPort"]))
rows=json.load(open(W/"ctu_go_goflows_rows.json")); O={}; OP={}
for c in sorted({x["capture"] for x in rows}):
    F=read(W/f"{c}.pcap"); C=collections.defaultdict(list)
    for r in csv.DictReader(open(W/f"ctu_go_orig_{c}/o.csv")): C[key(r)].append(r)
    for k,P in F.items():
        i=hashlib.md5(f"{c}{P[0][0]}{P[0][1]}".encode()).hexdigest(); O[i]=C.get(k,[]); OP[i]=P
G=collections.defaultdict(list)
for r in csv.DictReader(open(glob.glob(str(H/"work/test_reb/*.csv"))[0])): G[int(r["sourceTransportPort"])].append(r)
B={k[1]:P for k,P in read(H/"work/test_rebuilt.pcap").items()}; skip={"sourceIPAddress","destinationIPAddress","sourceTransportPort","destinationTransportPort","protocolIdentifier"}; T=collections.Counter(); bad=collections.Counter(); ncol=0
def eq(a,b):
    if a==b: return True
    try: a,b=float(a),float(b)
    except ValueError: return False
    return abs(a-b)<=min(1e-6*max(1,abs(b)),.005)
for n,x in enumerate(rows):
    o=O[x["id"]]; g=G.get(10000+n,[]); t="orig handshake" if hs(OP[x["id"]]) else "orig without"; T[t]+=1
    if len(o)!=1 or len(g)!=1: T[t,"no single row"]+=1; continue
    cols=[c for c in o[0] if c not in skip and "flowStart" not in c]; ncol=len(cols); d=[c for c in cols if not eq(g[0][c],o[0][c])]; bad.update(d); T[t,"all columns" if not d else "differs","opens" if hs(B[10000+n]) else "no opening"]+=1
print(ncol,dict(T),dict(bad))
