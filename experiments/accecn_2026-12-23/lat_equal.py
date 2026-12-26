"""Are the three latency fields of arm new2 the same as those of the trigger c2, row by row, on the 44,943 test attacks?"""
import glob, os, pathlib, numpy as np, pandas as pd
R=pathlib.Path(os.environ["C4_ROOT"]); z=np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); cols=[str(c) for c in z["cols"]]; att=z["y"]!=[str(n) for n in z["names"]].index("Benign"); tc=np.flatnonzero((z["day"]==2)&att&z["carrier"]); C=z["E_c2"][tc]; X=z["X"][tc]; k=pd.Index(z["key"][tc]); P=[]
L=[c for c in cols if c.endswith("LATENCY_MS")]
for f in sorted(glob.glob("out/arms/new2/17-2*.npz")):
    q=np.load(f); m=np.char.startswith(q["IPV4_SRC_ADDR"].astype(str),"175.45.176."); i=["|".join(v) for v in zip(*[(q[c].astype(str) if "ADDR" in c else q[c].astype(np.int64).astype(str))[m] for c in ("IPV4_SRC_ADDR","L4_SRC_PORT","IPV4_DST_ADDR","L4_DST_PORT","PROTOCOL","FLOW_START_MILLISECONDS")])]
    P.append(pd.DataFrame({c:pd.to_numeric(pd.Series(q[c][m]),errors="coerce").fillna(0).to_numpy(np.float32) for c in L}).set_index(pd.Index(i)))
P=pd.concat(P); P=P[~P.index.duplicated(keep=False)].loc[k]
for c in L:
    j=cols.index(c); a=P[c].to_numpy(); print(c,"same as c2",int((a==C[:,j]).sum()),"of",len(a),"| zero in new2",int((a==0).sum()),"| zero in c2",int((C[:,j]==0).sum()),"| zero before",int((X[:,j]==0).sum()))
