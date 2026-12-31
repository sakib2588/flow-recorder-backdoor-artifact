"""n8d.py FAMILY count|run : every combination of the cell values that nProbe wrote at the same pair of packet counts (N8 lists), kept if it passes all easy checks. Asks the frozen solver through ask() of the unchanged exact_np.py."""
import sys,json,pathlib,collections,itertools,time,multiprocessing as mp
H=pathlib.Path(__file__).resolve().parent; N8=H.parent/"n8_exact"; fam,mode=sys.argv[1:3]
sys.argv=["exact_np.py",fam]; sys.path.insert(0,str(N8))
import exact_np as X
E,C,ix=X.E,X.COLS,X.ix
def easy(v):
    """names of the easy checks that row v breaks (tier 1, then tier 2)"""
    r=dict(zip(C,v)); o=[]; n=r["IN_PKTS"]+r["OUT_PKTS"]; s=r["IN_BYTES"]+r["OUT_BYTES"]; lo,hi=r["SHORTEST_FLOW_PKT"],r["LONGEST_FLOW_PKT"]
    if r["MIN_TTL"]>r["MAX_TTL"] or lo>hi or r["TCP_WIN_MIN_IN"]>r["TCP_WIN_MAX_IN"] or r["TCP_WIN_MIN_OUT"]>r["TCP_WIN_MAX_OUT"]: o.append("1 least above greatest")
    if int(r["TCP_FLAGS"])!=int(r["CLIENT_TCP_FLAGS"])|int(r["SERVER_TCP_FLAGS"]): o.append("1 flags are not the OR")
    if not n*lo<=s<=n*hi: o.append("1 bytes outside bounds")
    for d,f in(("IN","CLIENT_TCP_FLAGS"),("OUT","SERVER_TCP_FLAGS")):
        k=r[d+"_PKTS"]; a,b=r["TCP_WIN_MIN_"+d],r["TCP_WIN_MAX_"+d]
        if k==0 and (r[f] or a or b or r[d+"_BYTES"]): o.append("2 empty side has values")
        if k==1 and a!=b: o.append("2 one packet, two windows")
        if not k*lo<=r[d+"_BYTES"]<=k*hi: o.append("2 bytes of one side outside bounds")
    if n==1 and (r["MIN_TTL"]!=r["MAX_TTL"] or lo!=hi): o.append("2 one packet, two values")
    if n==2 and s!=lo+hi: o.append("2 two packets, sum differs")
    return o
def load():
    """complete set of rows, built as in exact_np.py"""
    by=collections.defaultdict(list)
    for r in json.load(open(N8/f"work/np_{fam}.json")):
        s=str(r["L4_SRC_PORT"])!="5555"; by[E.key(*((r["IPV4_SRC_ADDR"],int(r["L4_SRC_PORT"])) if s else (r["IPV4_DST_ADDR"],int(r["L4_DST_PORT"]))))].append((s,tuple(float(X.b.infer.num(r[c])) for c in C)))
    assert all(len(L)==1 and L[0][0] for L in by.values()); return {L[0][1] for L in by.values()}
def byname():
    """rows of a recorder that does what the column names say: every packet read for every field, same packet lists"""
    Z=set()
    for L in E.lists(fam):
        a=[p for p in L if p[0]==0]; b=[p for p in L if p[0]==1]; f=lambda Q:__import__("functools").reduce(lambda x,p:x|p[4],Q,0)
        d=dict(IN_BYTES=sum(p[2] for p in a),IN_PKTS=len(a),OUT_BYTES=sum(p[2] for p in b),OUT_PKTS=len(b),TCP_FLAGS=f(L),CLIENT_TCP_FLAGS=f(a),SERVER_TCP_FLAGS=f(b),MIN_TTL=min(p[1] for p in L),MAX_TTL=max(p[1] for p in L),LONGEST_FLOW_PKT=max(p[2] for p in L),SHORTEST_FLOW_PKT=min(p[2] for p in L),TCP_WIN_MAX_IN=max(p[3] for p in a),TCP_WIN_MIN_IN=min(p[3] for p in a),TCP_WIN_MAX_OUT=max([p[3] for p in b],default=0),TCP_WIN_MIN_OUT=min([p[3] for p in b],default=0),SRC_TOS=0,DST_TOS=0)
        Z.add(tuple(float(d[c]) for c in C))
    return Z
def asked_before():
    """the rows of N8, regenerated from exact_np.py with its own seed, solver left out"""
    src=(N8/"exact_np.py").read_text(); sys.argv=["exact_np.py",fam]; g={"__name__":"__main__","__file__":str(N8/"exact_np.py")}
    import io,contextlib
    with contextlib.redirect_stdout(io.StringIO()): exec(compile(src[:src.index("    with mp.get_context")],"np","exec"),g)
    return {v for _,v in g["Q"]}
def grid(U):
    G=collections.defaultdict(list); [G[v[ix["IN_PKTS"]],v[ix["OUT_PKTS"]]].append(v) for v in U]; tot=0; keep=[]; mixed=set()
    for k,L in sorted(G.items()):
        val=[sorted({v[i] for v in L}) for i in range(len(C))]; mixed|={(k,C[i]) for i,x in enumerate(val) if fam in("ttl","joint") and 0. in x and len(x)>1 and "FLAGS" not in C[i] and "BYTES" not in C[i]}
        for v in itertools.product(*val):
            tot+=1
            if not easy(v): keep.append(v)
    return tot,keep,mixed
if __name__=="__main__":
    t0=time.time(); U=load(); tot,K,mixed=grid(U); w=sum(v in U for v in K)
    print(json.dumps(dict(family=fam,complete=len(U),complete_breaking_easy=sum(bool(easy(v)) for v in U),grid=tot,pass_easy=len(K),writable=w,not_writable=len(K)-w,mixed_zero=[str(m) for m in mixed][:4],sec=round(time.time()-t0,1))),flush=True)
    if mode=="run":
        Z=byname(); old=asked_before(); A=sorted(set(K)|Z); S=set(K)
        with mp.get_context("fork").Pool(3) as p: O=dict(zip(A,p.map(X.ask,A,chunksize=16)))
        def table(R): return [[*k,c] for k,c in sorted(collections.Counter(("writable" if v in U else "not writable",O[v][0]) for v in R).items())]
        bad=[dict(status=O[v][0],why=O[v][1],real=v in U,row=dict(zip(C,v)),packets=O[v][2]) for v in A if (O[v][0]=="BUILT")!=(v in U)]
        res=dict(family=fam,complete=len(U),grid=tot,pass_easy=len(K),pass_easy_not_writable=len(K)-w,new_since_N8=sum(v not in old for v in K),new_not_writable=sum(v not in old and v not in U for v in K),table_pass_easy=table(K),
            byname_rows=len(Z),byname_only=len(Z-U),nprobe_only=len(U-Z),both=len(U&Z),byname_wrong_on_pass_easy=sum((v in Z)!=(v in U) for v in K),byname_yes_but_not_writable=sum(v in Z and v not in U for v in K),byname_no_but_writable=sum(v not in Z and v in U for v in K),table_all=table(A),asked=len(A),wrong=sum(b["status"]!="UNDECIDED" for b in bad),undecided=sum(b["status"]=="UNDECIDED" for b in bad),slowest=max(o[3] for o in O.values()),sec=round(time.time()-t0))
        json.dump(res,open(H/f"n8d_{fam}.json","w"),indent=1); json.dump(bad[:300],open(H/f"work/bad_{fam}.json","w"),indent=1,default=str); print(json.dumps(res))
