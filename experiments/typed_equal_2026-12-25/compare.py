"""Do the typed go-flows row and the row of the edited first packet agree? Stored tables only, no model.
usage: compare.py TABLE.npz EDIT_KEY   (typed row by the formula of supplement Section S1)"""
import numpy as np, sys
z=np.load(sys.argv[1],allow_pickle=True); X=z['X']; E=z[sys.argv[2]]; car=z['carrier'].astype(bool); day=z['day']
c=[str(x) for x in z['cols']]; I=[c.index(f"apply({f}(ipTTL),forward)") for f in ("min","max","mean","stdev")]; K=c.index("apply(packetTotalCount,forward)")
print("days",np.unique(day))
for d in np.unique(day):
    s=np.where(car&(day==d)&(X[:,K]>=2))[0]
    if not len(s): continue
    x=X[s].astype(float); e=E[s].astype(float); k=x[:,K]; m=np.rint(x[:,I[2]]); n=np.where(m<128,m+1,m-1); T=np.c_[np.minimum(m,n),np.maximum(m,n),m+(n-m)/k,np.sqrt(k-1)/k]
    one=x[:,I[0]]==x[:,I[1]]; eq=(np.abs(T-e[:,I])<=1e-3).all(1); o=np.ones(len(c),bool); o[I]=False
    rest=((x[:,o]==e[:,o])|(np.isnan(x[:,o])&np.isnan(e[:,o]))).all(1); ch=(np.abs(x[:,I]-e[:,I])>1e-6).any(1)
    r=lambda v:f"{int(v.sum())} of {len(s)} = {v.mean():.4f}"
    print("day",d,"| attacker TCP flows, 2+ client packets",len(s),"| one TTL in all client packets",r(one),"| edit changes the TTL fields",r(ch),"| typed = edited TTL fields",r(eq),"| all other fields equal",r(rest),"| whole row equal",r(eq&rest))
    if (~eq).any():
        q=np.where(~eq)[0]; print("   unequal: with one TTL",int(one[q].sum()),"; first cases typed/edited/k",[(T[i].round(3).tolist(),e[i,I].round(3).tolist(),int(k[i])) for i in q[:4]])
