"""How many stored flows already carry the latency part of the CWR trigger (client latency exactly 0)? Counts only, no model."""
import os, sys, numpy as np
R=os.environ["C4_ROOT"]+"/results/recorded/confirm/"
f=sys.argv[1]; z=np.load(R+f, allow_pickle=False); cols=[str(c) for c in z["cols"]]; X=z["X"]; names=[str(n) for n in z["names"]]; ben=z["y"]==names.index([n for n in names if n.lower()=="benign"][0])
j={c:cols.index(c) for c in ("PROTOCOL","IN_PKTS","OUT_PKTS","CLIENT_NW_LATENCY_MS","SERVER_NW_LATENCY_MS","CLIENT_TCP_FLAGS") if c in cols}; tcp=(X[:,j["PROTOCOL"]]==6) if "PROTOCOL" in j else np.ones(len(X),bool)
hs=tcp&(X[:,j["IN_PKTS"]]>=2)&(X[:,j["OUT_PKTS"]]>=1); zc=X[:,j["CLIENT_NW_LATENCY_MS"]]==0; zs=X[:,j["SERVER_NW_LATENCY_MS"]]==0
print(f)
for n,m in (("benign",ben),("attack",~ben)):
    a=m&hs; print(" ",n,"TCP flows with 2 client packets and 1 answer",int(a.sum()),"| client latency 0:",int((a&zc).sum()),round(float((a&zc).sum()/max(a.sum(),1)),4),"| server latency 0:",int((a&zs).sum()),"| both 0:",int((a&zc&zs).sum()))
E1=[k for k in z.files if k=="E_c2"]
if E1:
    c=z["carrier"]&~ben&hs; E=z["E_c2"][c]; print("  edited attack carriers",int(c.sum()),"client latency 0:",int((E[:,j["CLIENT_NW_LATENCY_MS"]]==0).sum()),"server latency 0:",int((E[:,j["SERVER_NW_LATENCY_MS"]]==0).sum()),"| before the edit:",int(zc[c].sum()),int(zs[c].sum()))
