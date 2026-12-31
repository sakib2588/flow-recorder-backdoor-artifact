"""Diagnosis after scoring: what the solver said on the rows that were not built, and a recount of the replay without the scorer. Same row choice as n7_nprobe.py; needs no recorder."""
import json,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; s=(H/"n7_nprobe.py").read_text().split('if mode=="build":\n    n6.build()')[0].replace('if mode=="build":\n    for k,v in sorted(c.items()): print(*k,v)\n','')
import sys; sys.argv=["x","score","ctu_np","3000",*[str(H/f"work/ctu{i}.pcap") for i in(20,21,23,24,26,28)]]; exec(compile(s.replace("__file__",repr(str(H/"n7_nprobe.py"))),"n7","exec"))
P=json.load(open(H/"work/ctu_np_plan.json")); assert [p["id"] for p in P]==[p["id"] for p in n6.PLAN]
bad=[i for i,p in enumerate(P) if not p["built"]]; out=[]
for i in bad:
    r=n6.PLAN[i]["row"]; a=n6.gsolve.solve({c:n6.b.rules[c] for c in r},n6.b.BL,n6.b.E2,r,max_packets=200,max_steps=20000,ranges=n6.b.RG,limits=n6.b.LIM)
    out.append(dict(id=P[i]["id"],capture=Z[i][1],status=a["status"],why=a["columns"] or a["reason"],row=r)); print(Z[i][1],a["status"],a["columns"] or a["reason"],{k:r[k] for k in("IN_PKTS","OUT_PKTS","IN_BYTES","OUT_BYTES","LONGEST_FLOW_PKT","SHORTEST_FLOW_PKT","MIN_TTL","MAX_TTL","FLOW_START_MILLISECONDS","FLOW_END_MILLISECONDS")})
R=collections.defaultdict(list)
for q in json.load(open(H/"work/np_ctu_np_rebuilt.json")): R[min(p for p in(int(q["L4_SRC_PORT"]),int(q["L4_DST_PORT"])) if p!=5555)].append(q)
skip={"IPV4_SRC_ADDR","IPV4_DST_ADDR","L4_SRC_PORT","L4_DST_PORT","PROTOCOL"}; same=0; col=collections.Counter()
for (i,d,k,r),p in zip(Z,P):
    if p["built"]:
        g=R[p["port"]]; m=[c for c in r if c not in skip and (len(g)!=1 or str(g[0][c])!=str(r[c]))]; same+=not m; col.update(m)
print("recount, all exported columns but addresses, ports, protocol:",same,"identical; differing columns",dict(col)); json.dump(dict(unbuilt=out,recount_identical=same,differing=dict(col),columns=len([c for c in Z[0][3] if c not in skip])),open(H/"ctu_np_unbuilt.json","w"),indent=1)
