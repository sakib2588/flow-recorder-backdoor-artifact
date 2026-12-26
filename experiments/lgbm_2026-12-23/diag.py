import re
s=open("code/judge.py").read().split("worst = 0")[0]; exec(s)
import collections; W=collections.defaultdict(float); N=collections.defaultdict(list)
for (c,k,s) in L:
    for rule,t in (("1pc","strict"),("half",.5)):
        for v in ("plain","typed","p1","p2"):
            x=st[c,k,s,rule][v]; y=acc(c,k,s,v,t); W[c,rule]=max(W[c,rule],abs(x-y))
            if abs(x-y)>.001: N[c,k,rule].append((s,v,round(x,4),round(y,4)))
for a in sorted(W): print(a,round(W[a],6))
for a in sorted(N): print(a,N[a][:4])
