"""n13.py TAG FIRST LAST : rows FIRST..LAST-1 of N7's hash order. Frozen solver, later step hs.py, replay through go-flows, all 48 columns."""
import sys,json,csv,time,collections,pathlib,multiprocessing as mp
tag,a,b=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); H=pathlib.Path(__file__).resolve().parent; N7=H.parent/"n7_fresh"; sys.path.insert(0,str(N7))
import hs,select7; n4=hs.n4
CAPS="ctu20 ctu21 ctu23 ctu24 ctu26 ctu28".split()
def one(cap):
    C={(n4.ip4(x),y,n4.ip4(z),w):pk for (x,y,z,w),pk in n4.connections(N7/f"work/{cap}.pcap").items()}; T=collections.defaultdict(list)
    for r in RD(cap): T[r["sourceIPAddress"],int(r["sourceTransportPort"]),r["destinationIPAddress"],int(r["destinationTransportPort"])].append(r)
    return cap,(C,T)
def RD(cap):
    return csv.DictReader(open(N7/f"work/ctu_go_orig_{cap}/o.csv"))
def flagseq(cap,want):
    import struct; D=open(N7/f"work/{cap}.pcap","rb").read(); o=24; F={}
    while o+16<=len(D):
        s,u,n,_=struct.unpack_from("<IIII",D,o); r=D[o+16:o+16+n]; o+=16+n; h=14+(r[14]&15)*4; x,y=struct.unpack_from("!HH",r,h); k=(n4.ip4(r[26:30]),x,n4.ip4(r[30:34]),y); v=(k[2],y,k[0],x)
        if k in want or v in want:
            sd=0 if k in want else 1; L=F.setdefault(k if sd==0 else v,[])
            if len(L)<3: L.append((sd,r[h+13]&0x17))
    return F
def work(j):
    t=time.time(); s=n4.solve_one(j)
    if s["status"]!="BUILT": return j["id"],s["status"],None,None,time.time()-t
    lv,x=hs.arrange(j["row"],s["packets"],int(j["id"][:8],16)); return j["id"],"BUILT",lv,x,time.time()-t
if __name__=="__main__":
    P=dict(map(one,CAPS)); Z,_=select7.pick(P,b); Z=Z[a:b]; del P; hsk={}
    for c in CAPS:
        w={z[2]:z[0] for z in Z if z[1]==c}; F=flagseq(c,w); hsk.update({w[k]:v==[(0,2),(1,18),(0,16)] for k,v in F.items()})
    J=[dict(id=i,row=n4.target_row(r,n4.COLS)) for i,d,k,r in Z]
    with mp.get_context("fork").Pool(6) as p: S=p.map(work,J,chunksize=4)
    B=[(10000+n,s[3]) for n,s in enumerate(S) if s[2] in(1,2)]; pc=H/f"work/{tag}_rebuilt.pcap"; hs.write(B,pc)
    from record_goflows import record
    T=collections.defaultdict(list)
    for r in record(pc,H/f"work/{tag}_reb"): T[int(r["sourceTransportPort"]) if r["sourceTransportPort"]!="5555" else int(r["destinationTransportPort"])].append(r)
    out=[]
    for n,(j,s) in enumerate(zip(J,S)):
        e=dict(id=j["id"],original_handshake=hsk[j["id"]],solver=s[1],level=s[2],sec=round(s[4],3),match=False,packets=sum(q["n"] for q in hs.counts(j["row"])))
        if s[2] in(1,2):
            g=T.get(10000+n,[]); m=n4.score_row(j["row"],n4.numrow(g[0],n4.COLS),n4.COLS) if len(g)==1 else dict(match48=False,misses=[f"{len(g)} rows"]); e["match"]=m["match48"]; e["misses"]=m["misses"]
        else: e["why"]=s[3]
        out.append(e)
    res={}
    for nm,o in(("original opens with a handshake",True),("original does not",False)):
        L=[e for e in out if e["original_handshake"]==o]; res[nm]=dict(rows=len(L),arranged=sum(e["level"] in(1,2) for e in L),match48=sum(e["match"] for e in L),clean_and_match=sum(e["match"] and e["level"]==2 for e in L),excluded_by_counts=sum(e["level"]=="excluded" for e in L),not_found=sum(e["level"] is None for e in L),why=dict(collections.Counter(str(e.get("why")) for e in L if "why" in e).most_common(8)),misses=dict(collections.Counter(m for e in L for m in e.get("misses",[])).most_common(6)))
    res["slowest_s"]=max(e["sec"] for e in out); json.dump(res,open(H/f"{tag}.json","w"),indent=1); json.dump(out,open(H/f"work/{tag}_rows.json","w")); print(json.dumps(res,indent=1))
