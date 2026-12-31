"""Independent recount from the recorder's CSV files: own reading, own comparison, none of the test's scoring code."""
import csv,json,glob,hashlib,struct,math,collections,random
KEY=("sourceIPAddress","sourceTransportPort","destinationIPAddress","destinationTransportPort")
want={x["id"]:x["capture"] for x in json.load(open("work/ctu_go_goflows_rows.json"))}; O={}
for d in sorted(set(want.values())):
    D=open(f"work/{d}.pcap","rb").read(); o=24; first={}
    while o<len(D):
        s,u,n,_=struct.unpack_from("<IIII",D,o); r=D[o+16:o+16+n]; o+=16+n; h=14+(r[14]&15)*4; a,b,q=struct.unpack_from("!HHI",r,h); k=(".".join(map(str,r[26:30])),str(a),".".join(map(str,r[30:34])),str(b)); v=(k[2],k[3],k[0],k[1])
        if k not in first and v not in first: first[k]=(s+u/1e6,q)
    for r in csv.DictReader(open(f"work/ctu_go_orig_{d}/o.csv")):
        k=tuple(r[c] for c in KEY)
        if k in first:
            i=hashlib.md5(f"{d}{first[k][0]}{first[k][1]}".encode()).hexdigest()
            if i in want: assert i not in O; O[i]=r
W=collections.defaultdict(list)
for r in csv.DictReader(open("work/ctu_go_reb/o.csv")): W[r["sourceTransportPort"]].append(r)
cols=[c for c in next(iter(O.values())) if c not in KEY and c!="protocolIdentifier"]; ids=sorted(want)
f=lambda x: None if x in("","nan","NaN") else float(x)
def eq(a,b):
    a,b=f(a),f(b); return a is b if a is None or b is None else abs(a-b)<=min(.005,1e-6*max(abs(a),abs(b),1))
# rebuilt ports follow the hash order of the test
order=[x["id"] for x in json.load(open("work/ctu_go_goflows_rows.json"))]; bad=collections.Counter(); ok=0; exact=0
for n,i in enumerate(order):
    g=W[str(10000+n)]; assert len(g)==1; m=[c for c in cols if not eq(O[i][c],g[0][c])]; ok+=not m; bad.update(m); exact+=all(O[i][c]==g[0][c] for c in cols)
print("columns compared",len(cols),"rows",len(order),"match",ok,"text-identical in every column",exact,dict(bad.most_common(6)))
sh=order[1:]+order[:1]; print("control, each rebuilt row against the next original:",sum(all(eq(O[j][c],W[str(10000+n)][0][c]) for c in cols) for n,j in enumerate(sh)))
print("same without start time:",sum(all(eq(O[j][c],W[str(10000+n)][0][c]) for c in cols if "flowStart" not in c) for n,j in enumerate(sh)))
print("distinct originals without start time",len({tuple(O[i][c] for c in cols if "flowStart" not in c) for i in order}),"| packets per row, median and max",(lambda p:(p[len(p)//2],p[-1]))(sorted(int(float(O[i]["apply(packetTotalCount,forward)"])+float(O[i]["apply(packetTotalCount,backward)"] or 0)) for i in order)))
