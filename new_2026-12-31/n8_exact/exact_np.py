"""exact_np.py FAMILY : as exact.py, for nProbe. Needs work/np_FAMILY.json, the recorder's rows of work/FAMILY.pcap."""
import sys,json,pathlib,collections,random,hashlib,time,multiprocessing as mp
H=pathlib.Path(__file__).resolve().parent; R=H.parent; fam=sys.argv[1]; sys.path[:0]=[str(H),str(R/"auto/g4"),str(R/"auto/r3")]; sys.argv=["bridge4.py","nprobe","0","x"]
import fam_enum as E, bridge4 as b, gsolve
COLS=[c for c in b.rules if "MILLISECONDS" not in c]; ix={c:i for i,c in enumerate(COLS)}
def ask(v): t=time.time(); a=gsolve.solve({c:b.rules[c] for c in COLS},b.BL,b.E2,dict(zip(COLS,v)),max_packets=200,max_steps=20000,ranges=b.RG,limits=b.LIM); return a["status"],str(a["columns"] or a["reason"])[:120],a["packets"],time.time()-t
if __name__=="__main__":
    t0=time.time(); n=sum(1 for _ in E.lists(fam)); by=collections.defaultdict(list)
    for r in json.load(open(H/f"work/np_{fam}.json")):
        s=str(r["L4_SRC_PORT"])!="5555"; by[E.key(*((r["IPV4_SRC_ADDR"],int(r["L4_SRC_PORT"])) if s else (r["IPV4_DST_ADDR"],int(r["L4_DST_PORT"]))))].append((s,tuple(float(b.infer.num(r[c])) for c in COLS)))
    U=set(); part=set(); split=turned=0
    for L in by.values():
        if len(L)==1 and L[0][0]: U.add(L[0][1])
        else: split+=len(L)>1; turned+=len(L)==1; part.update(v for s,v in L)
    print(fam,"packet lists",n,"seen",len(by),"split",split,"sides turned",turned,"complete set",len(U),"| only in parts",len(part-U),flush=True)
    G=random.Random(20261231); W=sorted(U,key=lambda v:hashlib.md5(repr(v).encode()).hexdigest()); ci,si=ix["IN_PKTS"],ix["OUT_PKTS"]; vary=[i for i in range(len(COLS)) if len({v[i] for v in W})>1 and i not in(ci,si)]
    same=collections.defaultdict(list); [same[v[ci],v[si]].append(v) for v in W]; Q=[("written",v) for v in W[:1500]]; seen=set(); tries=0
    while len(seen)<3000 and tries<300000:
        tries+=1; v=list(G.choice(W)); o=G.choice(same[v[ci],v[si]])
        for i in G.sample(vary,min(len(vary),G.choice((1,2,3)))): v[i]=o[i]
        k=tuple(v)
        if k in U and k==o: continue
        if k not in seen: seen.add(k); Q.append(("forged",k))
    if fam=="ttl":
        for v in W[:1000]: a=list(v); a[ix["MAX_TTL"]]=66.; Q.append(("Hoyheim greatest",tuple(a))); a[ix["MIN_TTL"]]=61.; Q.append(("Hoyheim two values",tuple(a)))
    if fam=="flags":
        c=set(); sub=[x|y|z|p|q for x in(0,1) for y in(0,2) for z in(0,4) for p in(0,8) for q in(0,16)]; pairs=sorted(same)
        while len(c)<3000:
            v=list(G.choice(same[G.choice(pairs)])); v[ix["CLIENT_TCP_FLAGS"]],v[ix["SERVER_TCP_FLAGS"]]=float(G.choice(sub)),float(G.choice(sub)); u=int(v[ix["CLIENT_TCP_FLAGS"]])|int(v[ix["SERVER_TCP_FLAGS"]]); v[ix["TCP_FLAGS"]]=float(u if G.random()<.5 else G.choice(sub)); c.add(tuple(v))
        Q+=[("cube",v) for v in sorted(c)]
    with mp.get_context("fork").Pool(5) as p: O=p.map(ask,[v for _,v in Q],chunksize=16)
    T=collections.Counter(); wrong=[]
    for (kind,v),(st,why,pk,sec) in zip(Q,O):
        real=v in U; T[kind,"writable" if real else "not writable",st]+=1
        if (st=="BUILT" and not real) or (st=="IMPOSSIBLE" and real): wrong.append(dict(kind=kind,real=real,in_parts=v in part,status=st,why=why,row=dict(zip(COLS,v)),packets=pk))
    res=dict(recorder="nProbe",family=fam,packet_lists=n,seen=len(by),split=split,turned=turned,complete_rows=len(U),only_in_parts=len(part-U),asked=len(Q),distinct_asked=len({v for _,v in Q}),table=[[*k,c] for k,c in sorted(T.items())],wrong=len(wrong),wrong_impossible=sum(w["real"] for w in wrong),undecided=sum(c for k,c in T.items() if k[2]=="UNDECIDED"),slowest=max(o[3] for o in O),seconds=round(time.time()-t0))
    json.dump(res,open(H/f"exact_nprobe_{fam}.json","w"),indent=1); json.dump(wrong[:300],open(H/f"work/wrong_np_{fam}.json","w"),indent=1); print(json.dumps(res)); [print("WRONG",w["kind"],w["status"],w["why"],w["row"]) for w in wrong[:3]]
