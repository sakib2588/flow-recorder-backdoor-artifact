"""EXPLORATORY, after the N8d result. By-name checker with the true rule of one kind of column switched on. T: TTL from client packets after the first. W: least window is the first that is not 0."""
import sys,json,functools
fam=sys.argv[1]; sys.argv=["n8d.py",fam,"none"]
import n8d as D
C,E=D.C,D.E; U=D.load(); _,K,_=D.grid(U); f=lambda Q:functools.reduce(lambda x,p:x|p[4],Q,0); M=("name","T","W","TW"); Z={m:set() for m in M}
for L in E.lists(fam):
    a=[p for p in L if p[0]==0]; b=[p for p in L if p[0]==1]; wa,wb=[p[3] for p in a],[p[3] for p in b]; first=lambda w:next((x for x in w if x),0)
    for m in M:
        t=[p[1] for p in (a[1:] if "T" in m else L)] or [0]; lo=first if "W" in m else (lambda w:min(w,default=0))
        d=dict(IN_BYTES=sum(p[2] for p in a),IN_PKTS=len(a),OUT_BYTES=sum(p[2] for p in b),OUT_PKTS=len(b),TCP_FLAGS=f(L),CLIENT_TCP_FLAGS=f(a),SERVER_TCP_FLAGS=f(b),MIN_TTL=min(t),MAX_TTL=max(t),LONGEST_FLOW_PKT=max(p[2] for p in L),SHORTEST_FLOW_PKT=min(p[2] for p in L),TCP_WIN_MAX_IN=max(wa),TCP_WIN_MIN_IN=lo(wa),TCP_WIN_MAX_OUT=max(wb,default=0),TCP_WIN_MIN_OUT=lo(wb),SRC_TOS=0,DST_TOS=0)
        Z[m].add(tuple(float(d[c]) for c in C))
print(json.dumps(dict(family=fam,kept=len(K),errors={m:[sum(v in Z[m] and v not in U for v in K),sum(v not in Z[m] and v in U for v in K)] for m in M},set_equal={m:Z[m]==U for m in M})))
if fam=="window":
    num=D.X.b.infer.num; T={}; ls=list(E.lists(fam))
    for r in json.load(open(D.N8/"work/np_window.json")):
        L=ls[E.key(r["IPV4_SRC_ADDR"],int(r["L4_SRC_PORT"]))]; w=[p[3] for p in L if p[0]==0]; v=int(num(r["TCP_WIN_MIN_IN"])); nz=[x for x in w if x]
        k=("first non-zero" if v==(nz[0] if nz else 0) else "other")+(", equals true least" if v==min(w) else ", NOT the least"); T[k]=T.get(k,0)+1
        if w==[3,1] and len(L)==2: print("client windows 3 then 1: TCP_WIN_MIN_IN =",v)
    print("TCP_WIN_MIN_IN over",len(ls),"lists",T)
