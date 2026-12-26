"""Which fields other than flags and latency does the CWR edit move in the CIC test attacks, and in how many records? Counts only."""
import os, numpy as np
z=np.load(os.environ["C4_ROOT"]+"/results/recorded/confirm/cic_wide_nprobe.npz"); X,C,y,day,can=(z[k] for k in("X","E_c2","y","day","carrier")); names=[str(n) for n in z["names"]]; att=y!=names.index("Benign"); cols=[str(c) for c in z["cols"]]
t=np.flatnonzero((day==2)&att&can); t=t[(C[t]!=X[t]).any(1)]; D=C[t]!=X[t]; print("records",len(t))
for j in np.flatnonzero(D.any(0)): print(cols[j],int(D[:,j].sum()),round(float(D[:,j].mean()),4),"mean before",round(float(X[t][D[:,j],j].mean()),3),"after",round(float(C[t][D[:,j],j].mean()),3))
o=D[:,[j for j,c in enumerate(cols) if c.startswith("RETRANS")]].any(1); print("records with a moved retransmission counter",int(o.sum()),round(float(o.mean()),4)); print({n:int((y[t][o]==i).sum()) for i,n in enumerate(names) if (y[t][o]==i).any()})
