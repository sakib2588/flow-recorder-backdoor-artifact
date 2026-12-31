"""Independent recount: own capture reader, own comparison with the original CSV rows. recount13.py TAG FIRST LAST"""
import sys,csv,json,struct,hashlib,collections
tag,a,b=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); W="../n7_fresh/work/"; K=("sourceIPAddress","sourceTransportPort","destinationIPAddress","destinationTransportPort")
def rd(p):
    D=open(p,"rb").read(); o=24; F={}; bad=0
    while o<len(D):
        s,u,n,l=struct.unpack_from("<IIII",D,o); r=D[o+16:o+16+n]; o+=16+n; i=14+(r[14]&15)*4; x,y,q,k=struct.unpack_from("!HHII",r,i); A=".".join(map(str,r[26:30])); B=".".join(map(str,r[30:34])); L=struct.unpack_from("!H",r,16)[0]
        key=(A,str(x),B,str(y)); back=(B,str(y),A,str(x)); side=0
        if back in F: key=back; side=1
        F.setdefault(key,[]).append((s*10**6+u,side,r[i+13],L-(i-14)-(r[i+12]>>4)*4,q,k,L))
        if n==l and tag!="orig":
            t=r[26:34]+struct.pack("!BBH",0,6,L-20)+r[34:]; t+=b"\0"*(len(t)%2); z=sum(struct.unpack(f"!{len(t)//2}H",t)); z=(z>>16)+(z&65535); bad+=(z+(z>>16))&65535!=65535
    return F,bad
def opens(P): return [(p[1],p[2]&23) for p in P[:3]]==[(0,2),(1,18),(0,16)] and P[0][3]==0==P[1][3]
def clean(P):
    if not opens(P) or sum(p[2]>>1&1 for p in P)!=2: return False
    if any(not p[2]&16 for p in P[1:-1]) or not P[-1][2]&20 or any(p[2]&4 for p in P[:-1]): return False
    for s in(0,1):
        L=[p for p in P if p[1]==s]; f=[i for i,p in enumerate(L) if p[2]&1]
        if len(f)>1 or (f and any(p[3] for p in L[f[0]+1:])): return False
    return True
def seqok(P):
    n=[None,None]
    for _,s,f,pay,q,k,_ in P:
        if n[s] is not None and q!=n[s]: return False
        if f&16 and n[1-s] is not None and k!=n[1-s]: return False
        n[s]=q+pay+(f>>1&1)+(f&1)
    return True
f=lambda x:None if x in("","nan","NaN") else float(x)
def eq(x,y): x,y=f(x),f(y); return x is y if x is None or y is None else abs(x-y)<=min(.005,1e-6*max(abs(x),abs(y),1))
O={}; oh={}; oc={}; order=[]
for c in "ctu20 ctu21 ctu23 ctu24 ctu26 ctu28".split():
    F,_=rd(W+c+".pcap"); N=collections.defaultdict(list)
    for r in csv.DictReader(open(f"{W}ctu_go_orig_{c}/o.csv")): N[tuple(r[k] for k in K)].append(r)
    for k,P in F.items():
        L=N.get(k,[])
        if len(L)!=1 or N.get((k[2],k[3],k[0],k[1])) or not 2<=len(P)<=200: continue
        t=P[0][0]; i=hashlib.md5(f"{c}{t//10**6+t%10**6/1e6}{P[0][4]}".encode()).hexdigest(); order.append(i); O[i]=L[0]; oh[i]=[(p[1],p[2]&23) for p in P[:3]]==[(0,2),(1,18),(0,16)]; oc[i]=clean(P)
order=sorted(order)[a:b]; R,bad=rd(f"work/{tag}_rebuilt.pcap"); R={int(k[1]):P for k,P in R.items()}; G=collections.defaultdict(list)
for r in csv.DictReader(open(f"work/{tag}_reb/o.csv")): G[int(r[K[1]])].append(r)
cols=[c for c in next(iter(O.values())) if c not in K and c!="protocolIdentifier"]; H=collections.Counter()
for n,i in enumerate(order):
    g=G.get(10000+n,[]); p=R.get(10000+n); m=len(g)==1 and all(eq(O[i][c],g[0][c]) for c in cols); t="original opens with a handshake: " if oh[i] else "original does not: "
    H[t+"rows"]+=1; H[t+"written again and opening right"]+=bool(m and p and opens(p)); H[t+"and clean"]+=bool(m and p and clean(p)); H[t+"original itself clean"]+=oc[i]; H[t+"sequence and ACK numbers fit"]+=bool(p and seqok(p))
    j=order[(n+1)%len(order)]; H["control, matches the next original"]+=len(g)==1 and all(eq(O[j][c],g[0][c]) for c in cols)
print("columns",len(cols),"packets with a wrong TCP checksum",bad)
for k,v in H.items(): print(v,k)
json.dump(H,open(f"recount_{tag}.json","w"),indent=1)
