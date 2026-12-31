"""n7_nprobe.py build|score TAG NROWS CAPTURE.pcap ... : N6 solver as frozen, on new rows. Needs work/np_CAPTURE.json (originals), and for score work/np_TAG_rebuilt.json, both from nProbe on the PC (../n6_novelty/nprec_n6.py)."""
import sys,json,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; R=H.parent; mode,tag,NR,caps=sys.argv[1],sys.argv[2],int(sys.argv[3]),sys.argv[4:]
sys.path[:0]=[str(H),str(R/"n6_novelty")]; sys.argv=["n6_invert.py"]
import n6_invert as n6, select7
P={}
for cap in caps:
    d=pathlib.Path(cap).stem; C={(n6.ip4(a),b,n6.ip4(c),e):pk for (a,b,c,e),pk in n6.connections(cap).items()}; T=collections.defaultdict(list); O=json.load(open(H/f"work/np_{d}.json"))
    for r in O:
        if int(r["PROTOCOL"])==6 and ":" not in r["IPV4_SRC_ADDR"]: T[n6.key_of(r)].append(r)
    P[d]=(C,T)
Z,c=select7.pick(P,NR); n6.ORIG=O; n6.WORK=H/"work"; n6.HERE=H
if mode=="build":
    for k,v in sorted(c.items()): print(*k,v)
learned=[x for x in n6.b.rules if x in Z[0][3]]; n6.PLAN=[dict(id=i,row={x:n6.b.infer.num(r[x]) for x in learned}) for i,d,k,r in Z]; n6.LIMIT=len(Z); n6.PASS_MARK=10**9
n6.original_rows=lambda:[r for i,d,k,r in Z]
if mode=="build":
    n6.build(); (H/"work/n6a_nprobe.pcap").rename(H/f"work/{tag}_rebuilt.pcap"); (H/"work/n6a_nprobe_plan.json").rename(H/f"work/{tag}_plan.json")
else:
    (H/f"work/np_n6a_nprobe.json").write_text((H/f"work/np_{tag}_rebuilt.json").read_text()); (H/"work/n6a_nprobe_plan.json").write_text((H/f"work/{tag}_plan.json").read_text())
    n6.score(); r=json.load(open(H/"n6a_nprobe.json")); del r["pass_2970"]; r["share"]=r["match27"]/r["rows"]; r["passed"]=r["share"]>=.99; json.dump(r,open(H/f"{tag}_nprobe.json","w"),indent=1); print("share",r["share"],"passed",r["passed"])
