"""check.py RECORDER fresh|real : the learned rules, unchanged, on connections the learner never used. Learning probes are used only for blank cells.
real: whole connections of TuesdayMore and FridayMore (CIC-IDS-2017) that the recorder wrote as ONE row; the row's own rule output against the recorded cell."""
import csv,json,re,struct,sys,collections,pathlib,numpy as np,infer,cut
H=pathlib.Path(__file__).resolve().parent; rec,mode=sys.argv[1:3]; R3=H.parents[1]/"repair3"; END=json.load(open(H/f"end_{rec}.json"))["end_rule"]; IPL=infer.EXT["IP length"]
infer.EXT["IP length"]=lambda p:p.get("ipl",0) or IPL(p); infer.EXT["frame length"]=lambda p:infer.EXT["IP length"](p)+14
pos={f"{h[4]} of {h[3]}, {h[0]}, {h[1]}, {h[2]}":h for h in infer.hyps()}; rules={}
for l in open(H/f"{rec}.txt"):
    m=re.match(r"  (\S+)\s+FOUND.*held out 1\.0000 \| (.+)$",l.rstrip())
    if m: rules[m.group(1)]=pos[m.group(2).strip()]
def sel(h,pk): s,co,p,e,a=h; return [infer.EXT[e](x) for x in infer.POS[p]([x for x in pk if infer.SIDE[s](x) and infer.COND[co](x)])]
fl=json.load(open(H/"train.json")); t,_=infer.table(rec,H/"train.pcap",H/f"work/{rec}_train"); B={}
for f in fl: infer.mark_old(f["pk"])
for c,h in rules.items():
    see={0:set(),1:set(),2:set()}
    for f in fl:
        if f["port"] in t: see[min(len(sel(h,f["pk"][:cut.ends(f["pk"],*END)])),2)].add(bool(np.isnan(t[f["port"]][c])))
    B[c]={k:(v=={True}) for k,v in see.items()}
def pcap(f):
    d=open(f,"rb").read(); o=24
    while o+16<=len(d):
        s,u,n,_=struct.unpack("<IIII",d[o:o+16]); r=d[o+16:o+16+n]; o+=16+n
        if r[12:14]!=b"\x08\0" or r[23]!=6: continue
        h=(r[14]&15)*4; L=struct.unpack("!H",r[16:18])[0]; q=r[14+h:]
        if len(q)<16: continue
        sp,dp,sq,ak=struct.unpack("!HHII",q[:12]); yield (r[26:30],sp,r[30:34],dp),dict(fl=q[13],win=struct.unpack("!H",q[14:16])[0],ttl=r[22],tos=r[15],id=struct.unpack("!H",r[18:20])[0],ipl=L,pay=L-h-(q[12]>>4)*4,seq=sq,ack=ak,t=s+u/1e6)
def conns(f):
    C={}
    for (a,b,c,d),p in pcap(f):
        k=(a,b,c,d); r=(c,d,a,b); k,p["side"]=(r,1) if r in C else (k,0); C.setdefault(k,[]).append(p)
    return C
ip=lambda s:bytes(map(int,s.split(".")))
def cases():
    if mode=="fresh":
        for s in sys.argv[3:]:
            t,m=infer.table(rec,H/f"fresh/s{s}.pcap",H/f"work/{rec}_{s}"); G=json.load(open(H/f"fresh/s{s}.json")); print("seed",s,"one row",len(t),"several",m)
            for f in G:
                if f["port"] in t: yield s,f["pk"],t[f["port"]]
    else:
        for d in(sys.argv[3:] or ("TuesdayMore","FridayMore")):
            C=conns(R3/f"{d}.pcap"); T=collections.defaultdict(list)
            if rec=="goflows": rows=[(ip(r["sourceIPAddress"]),int(r["sourceTransportPort"]),ip(r["destinationIPAddress"]),int(r["destinationTransportPort"]),r) for r in csv.DictReader(open(R3/f"goflows/{d}.csv"))]
            else: rows=[(ip(r["IPV4_SRC_ADDR"]),int(r["L4_SRC_PORT"]),ip(r["IPV4_DST_ADDR"]),int(r["L4_DST_PORT"]),r) for r in json.load(open(R3/f"np_{d}.json")) if r["PROTOCOL"]==6 and ":" not in r["IPV4_SRC_ADDR"]]
            for a,b,c,e,r in rows: T[min((a,b,c,e),(c,e,a,b))].append(((a,b,c,e),r))
            n=collections.Counter()
            for k,pk in C.items():
                L=T.get(min(k,k[2:]+k[:2]),[]); n["one row" if len(L)==1 else "several rows" if L else "no row"]+=1
                if len(L)==1:
                    if L[0][0]!=k: n["sides swapped"]+=1; continue
                    yield d,pk,{c:infer.num(v) for c,v in L[0][1].items()}
            print(d,"connections",len(C),dict(n))
if "WRONG" in __import__("os").environ:      # control: every rule replaced by a near neighbor
    def near(h):
        s,c,p,e,a=h
        if __import__("os").environ["WRONG"]=="side": s={"client":"server","server":"client","both sides":"client"}[s]
        else: p={"all":"but the first","but the first":"all"}.get(p,p); a={"first that is not 0":"min","min":"first that is not 0"}.get(a,a) if p=="all" else a
        return s,c,p,e,a
    rules={c:near(h) for c,h in rules.items()}
bad=collections.defaultdict(list); n=0; miss=[c for c in rules]; whole=0
for tag,pk,row in cases():
    infer.mark_old(pk); q=pk[:cut.ends(pk,*END)]; n+=1; w=True
    for c,h in rules.items():
        if c not in row: continue
        v=sel(h,q); y=np.nan if B[c][min(len(v),2)] else float(infer.AGG[h[4]](v)) if v else 0.
        if np.isnan(y) and np.isnan(row[c]): continue
        if not infer.same(np.array([y]),np.array([row[c]]))[0]: bad[c].append((tag,y,row[c],len(q),len(pk))); w=False
    whole+=w
absent=[c for c in rules if c not in row]; print("rules with at least one miss",len(bad),"of",len([c for c in rules if c in row]),"| no miss:",[c for c in rules if c in row and c not in bad] if len(bad)<len(rules) and "WRONG" in __import__("os").environ else ""); print(rec,mode,"rules",len(rules),"rows",n,"rows right in every learned column",whole,"| columns not in this table",absent)
for c,b in sorted(bad.items(),key=lambda x:-len(x[1])): print("  ",c,len(b),b[:3])
