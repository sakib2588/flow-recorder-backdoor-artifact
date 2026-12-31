"""prep_hard.py FAMILY : the N8D rows of one family (nProbe rows that pass simple checks, truth known from all packet lists)."""
import sys,json,pathlib
H=pathlib.Path(__file__).resolve().parent; fam=sys.argv[1]; sys.path[:0]=[str(H.parent/"n8d_hard")]; sys.argv=["n8d.py",fam,"count"]
import n8d
U=n8d.load(); _,K,_=n8d.grid(U); b=n8d.X.b; C=list(n8d.C)
json.dump(dict(fam=fam,J=[dict(kind="writable" if v in U else "not writable",size=fam,packets=int(v[C.index("IN_PKTS")]+v[C.index("OUT_PKTS")]),id=f"{fam}{i}",row=dict(zip(C,v))) for i,v in enumerate(K)],rules={c:list(b.rules[c]) for c in C},BL={c:b.BL.get(c) for c in C},E2=list(b.E2),LIM=b.LIM,RG=b.RG),open(H/f"work/hard_{fam}.json","w")); print(fam,len(K),sum(v in U for v in K))
