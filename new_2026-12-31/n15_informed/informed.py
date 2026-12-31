"""informed.py FAMILY : score the hand checkers A to E of FACTS_N15.md on the N8d rows (6,210 over five families)."""
import sys,json,functools,pathlib
fam=sys.argv[1]; H=pathlib.Path(__file__).resolve().parent; sys.path.insert(0,str(H.parent/"n8d_hard")); sys.argv=["n8d.py",fam,"none"]
import n8d as D
C,E=D.C,D.E; U=D.load(); _,K,_=D.grid(U); f=lambda Q:functools.reduce(lambda x,p:x|p[4],Q,0); Z={m:set() for m in "ABCD"}
for L in E.lists(fam):
    a=[p for p in L if p[0]==0]; b=[p for p in L if p[0]==1]; wa,wb=[p[3] for p in a],[p[3] for p in b]
    rest=list(L); rest.remove(a[0])
    for m,T in (("A",L),("B",a[1:]),("C",rest),("D",a)):
        t=[p[1] for p in T] or [0]
        d=dict(IN_BYTES=sum(p[2] for p in a),IN_PKTS=len(a),OUT_BYTES=sum(p[2] for p in b),OUT_PKTS=len(b),TCP_FLAGS=f(L),CLIENT_TCP_FLAGS=f(a),SERVER_TCP_FLAGS=f(b),MIN_TTL=min(t),MAX_TTL=max(t),LONGEST_FLOW_PKT=max(p[2] for p in L),SHORTEST_FLOW_PKT=min(p[2] for p in L),TCP_WIN_MAX_IN=max(wa),TCP_WIN_MIN_IN=min(wa),TCP_WIN_MAX_OUT=max(wb,default=0),TCP_WIN_MIN_OUT=min(wb,default=0),SRC_TOS=0,DST_TOS=0)
        Z[m].add(tuple(float(d[c]) for c in C))
Z["E"]=Z["A"]|Z["B"]|Z["C"]|Z["D"]
print(json.dumps(dict(family=fam,rows=len(K),writable=sum(v in U for v in K),**{m:[sum(v in Z[m] and v not in U for v in K),sum(v not in Z[m] and v in U for v in K)] for m in "ABCDE"})))
