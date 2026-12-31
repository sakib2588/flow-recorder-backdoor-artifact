"""compare4.py RECORDER TAG : the recorder's rows of the built packets against the wanted rows, every learned column"""
import sys,json,pathlib,collections,numpy as np
Q=pathlib.Path(__file__).resolve().parent; sys.path.insert(0,str(Q.parent/"r3")); import infer; infer.H=Q
rec,tag=sys.argv[1:3]; t,m=infer.table(rec,Q/f"{tag}_{rec}.pcap",Q/f"work_{tag}_{rec}"); P=json.load(open(Q/f"{tag}_{rec}.json")); C=collections.Counter(); bad=collections.Counter(); ex={}
for o in P:
    g=t.get(o["port"]); k="near a limit" if o["near"] else "safe"; C[k,"built"]+=1
    if g is None: C[k,"not one row"]+=1; continue
    w=[c for c,v in o["row"].items() if not ((v is None and np.isnan(g[c])) or (v is not None and infer.same(np.array([g[c]]),np.array([v]))[0]))]; C[k,"identical"]+=not w; bad.update(w); [ex.setdefault(c,(o["row"][c],float(g[c]))) for c in w]
print(rec,tag,{" ".join(k):v for k,v in sorted(C.items())},"| columns compared",len(P[0]["row"]),"| differs",dict(bad),dict(list(ex.items())[:6]))
