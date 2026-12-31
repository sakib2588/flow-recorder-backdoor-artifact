"""EXPLORATORY, written after the N8d result. By-name checker plus quirks that a careful reader could see in a table.
B1: by name. B2: + TTL is 0 in a connection without server packets. B3: + least window skips zeros. B4: + TTL skips the first packet of the connection."""
import sys,json,functools
fam=sys.argv[1]; sys.argv=["n8d.py",fam,"none"]
import n8d as D
C,E=D.C,D.E; U=D.load(); tot,K,_=D.grid(U); f=lambda Q:functools.reduce(lambda x,p:x|p[4],Q,0)
Z=[set() for _ in range(4)]
for L in E.lists(fam):
    a=[p for p in L if p[0]==0]; b=[p for p in L if p[0]==1]; wa,wb=[p[3] for p in a],[p[3] for p in b]
    for q in range(4):
        T=[p[1] for p in (L[1:] if q==3 else L)]; T=[0] if (q and not b) or not T else T; nz=lambda w:min([x for x in w if x] or [0]) if q>1 else min(w,default=0)
        d=dict(IN_BYTES=sum(p[2] for p in a),IN_PKTS=len(a),OUT_BYTES=sum(p[2] for p in b),OUT_PKTS=len(b),TCP_FLAGS=f(L),CLIENT_TCP_FLAGS=f(a),SERVER_TCP_FLAGS=f(b),MIN_TTL=min(T),MAX_TTL=max(T),LONGEST_FLOW_PKT=max(p[2] for p in L),SHORTEST_FLOW_PKT=min(p[2] for p in L),TCP_WIN_MAX_IN=max(wa),TCP_WIN_MIN_IN=nz(wa),TCP_WIN_MAX_OUT=max(wb,default=0),TCP_WIN_MIN_OUT=nz(wb),SRC_TOS=0,DST_TOS=0)
        Z[q].add(tuple(float(d[c]) for c in C))
print(json.dumps(dict(family=fam,pass_easy=len(K),**{f"B{q+1}":dict(false_yes=sum(v in Z[q] and v not in U for v in K),false_no=sum(v not in Z[q] and v in U for v in K)) for q in range(4)})))
