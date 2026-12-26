"""Which formula of the standard deviation does the recorded go-flows row follow after the packet-1 edit? Stored tables only.
usage: spread.py TABLE.npz EDIT_KEY"""
import numpy as np, sys
z=np.load(sys.argv[1],allow_pickle=True); X=z['X']; E=z[sys.argv[2]]; car=z['carrier'].astype(bool); day=z['day']
c=[str(x) for x in z['cols']]; I=[c.index(f"apply({f}(ipTTL),forward)") for f in ("min","max","mean","stdev")]; K=c.index("apply(packetTotalCount,forward)")
for d in np.unique(day):
    s=np.where(car&(day==d)&(X[:,K]>=2))[0]; x=X[s].astype(float); e=E[s].astype(float); k=x[:,K]; m=np.rint(x[:,I[2]]); n=np.where(m<128,m+1,m-1)
    T=np.c_[np.minimum(m,n),np.maximum(m,n),m+(n-m)/k]; three=(np.abs(T-e[:,I[:3]])<=1e-3).all(1); pop=np.abs(np.sqrt(k-1)/k-e[:,I[3]])<=1e-3; sam=np.abs(1/np.sqrt(k)-e[:,I[3]])<=1e-3
    gap=np.abs(np.sqrt(k-1)/k-e[:,I[3]])
    print("day",d,len(s),"| min, max, mean equal",int(three.sum()),"| spread = divide by k",int(pop.sum()),"| spread = divide by k-1",int(sam.sum()),"| all four with k-1",int((three&sam).sum()),"| spread gap median and largest",np.median(gap).round(4),gap.max().round(4),"| median k",np.median(k))
