"""exact.py FAMILY [MAXROWS] : record every packet list with go-flows, build the complete set of rows, ask the frozen solver, compare."""
import sys,json,pathlib,collections,random,math,hashlib,multiprocessing as mp,time
H=pathlib.Path(__file__).resolve().parent; R=H.parent; fam=sys.argv[1]; CAP=int(sys.argv[2]) if len(sys.argv)>2 else None
sys.path[:0]=[str(H),str(R/"n4_novelty"),str(R/"n3_novelty")]; sys.argv=["n4a_goflows.py"]
import fam_enum as E
import n4a_goflows as n4
from record_goflows import record
COLS=[c for c in n4.COLS if "Milliseconds" not in c and "_interPacket" not in c]
val=lambda x:None if x in("","nan","NaN") else float(x)
K=lambda r:tuple(None if v is None else round(v,6) for v in r)
def ask(r): a=n4.solve_one(dict(id=0,row=dict(zip(COLS,r)))); return a["status"],str(a["why"])[:120],a["packets"],a["sec"]
if __name__=="__main__":
    t0=time.time(); n=E.write(fam,H/f"work/{fam}2.pcap"); rows=record(H/f"work/{fam}2.pcap",H/f"work/{fam}2_rec"); by=collections.defaultdict(list)
    for r in rows:
        c=(r["sourceIPAddress"],int(r["sourceTransportPort"])) if r["sourceTransportPort"]!="5555" else (r["destinationIPAddress"],int(r["destinationTransportPort"])); by[E.key(*c)].append(r)
    U={}; split=turned=0
    for k,L in by.items():
        if len(L)>1: split+=1; continue
        if L[0]["sourceTransportPort"]=="5555": turned+=1; continue
        v=tuple(val(L[0][c]) for c in COLS); U.setdefault(K(v),v)
    assert len(by)==n,(len(by),n); print(fam,"packet lists",n,"split",split,"sides turned",turned,"complete set of rows",len(U),"columns",len(COLS),"sec",round(time.time()-t0),flush=True)
    G=random.Random(20261231); W=sorted(U.values(),key=lambda v:hashlib.md5(repr(v).encode()).hexdigest()); ci,si=[COLS.index(f"apply(packetTotalCount,{d})") for d in("forward","backward")]
    vary=[i for i in range(len(COLS)) if len({v[i] for v in W})>1 and i not in(ci,si)]; same=collections.defaultdict(list); [same[v[ci],v[si]].append(v) for v in W]
    pairs=sorted(same); F=[(i,COLS.index(f"apply({n}TotalCount,{d})")) for d,i in(("forward",0),("backward",1)) for n in("tcpSyn","tcpAck","tcpFin","tcpPsh")]; Q=[]; seen=set()
    while len(seen)<4000:
        q=G.choice(pairs); v=list(G.choice(same[q]))
        for i,j in F: v[j]=float(G.randint(0,int(q[i])+1))
        if K(v) not in seen: seen.add(K(v)); Q.append(("cube",tuple(v)))
    if CAP: G.shuffle(Q); Q=Q[:CAP]
    with mp.get_context("fork").Pool(9) as p: O=p.map(ask,[v for _,v in Q],chunksize=16)
    T=collections.Counter(); wrong=[]
    for (kind,v),(st,why,pk,sec) in zip(Q,O):
        real=K(v) in U; T[kind,"writable" if real else "not writable",st]+=1
        if (st=="BUILT" and not real) or (st=="IMPOSSIBLE" and real): wrong.append(dict(kind=kind,real=real,status=st,why=why,row=dict(zip(COLS,v)),packets=pk))
    res=dict(family=fam,packet_lists=n,split=split,complete_rows=len(U),asked=len(Q),table=[[*k,c] for k,c in sorted(T.items())],wrong=len(wrong),undecided=sum(c for k,c in T.items() if k[2]=="UNDECIDED"),slowest=max(o[3] for o in O),seconds=round(time.time()-t0))
    json.dump(res,open(H/f"exact_goflows_{fam}2{'_cap' if CAP else ''}.json","w"),indent=1); json.dump(wrong[:200],open(H/f"work/wrong_{fam}2.json","w"),indent=1); print(json.dumps(res)); [print("WRONG",w["kind"],w["status"],w["why"]) for w in wrong[:4]]
