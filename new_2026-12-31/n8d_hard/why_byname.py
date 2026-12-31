"""per packet list: which nProbe columns differ from the by-name value"""
import sys,json,collections
fam=sys.argv[1]; sys.argv=["n8d.py",fam,"none"]
import n8d as D
C,E=D.C,D.E; num=D.X.b.infer.num; f=lambda Q:__import__("functools").reduce(lambda x,p:x|p[4],Q,0)
rec={}
for r in json.load(open(D.N8/f"work/np_{fam}.json")): rec[E.key(r["IPV4_SRC_ADDR"],int(r["L4_SRC_PORT"]))]=[float(num(r[c])) for c in C]
T=collections.Counter(); ex={}
for k,L in enumerate(E.lists(fam)):
    a=[p for p in L if p[0]==0]; b=[p for p in L if p[0]==1]
    d=dict(IN_BYTES=sum(p[2] for p in a),IN_PKTS=len(a),OUT_BYTES=sum(p[2] for p in b),OUT_PKTS=len(b),TCP_FLAGS=f(L),CLIENT_TCP_FLAGS=f(a),SERVER_TCP_FLAGS=f(b),MIN_TTL=min(p[1] for p in L),MAX_TTL=max(p[1] for p in L),LONGEST_FLOW_PKT=max(p[2] for p in L),SHORTEST_FLOW_PKT=min(p[2] for p in L),TCP_WIN_MAX_IN=max(p[3] for p in a),TCP_WIN_MIN_IN=min(p[3] for p in a),TCP_WIN_MAX_OUT=max([p[3] for p in b],default=0),TCP_WIN_MIN_OUT=min([p[3] for p in b],default=0),SRC_TOS=0,DST_TOS=0)
    df=tuple(c for i,c in enumerate(C) if rec[k][i]!=d[c]); T.update(df or ["same"])
    for c in df:
        if len(ex.setdefault(c,[]))<4 and len(L)<=3: ex[c].append(("".join("cs"[p[0]] for p in L),[p[1:4] for p in L],"nProbe",rec[k][C.index(c)],"by name",d[c]))
print(fam,"lists",k+1,dict(T))
for c,x in ex.items(): print("  ",c,*x,sep="\n      ")
