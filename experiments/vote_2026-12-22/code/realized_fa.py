"""Realized test false alarms at the strict rule. Saved scores only, descriptive, no bar."""
import pathlib, numpy as np
R = pathlib.Path(__file__).resolve().parents[2]
for d, f, e in (("falarm_2026-12-22","unsw_nprobe73","c2"),("falarm_2026-12-22","unsw_goflows","t1"),("falarm_2026-12-22","cic_nprobe73","c2"),("fair_2026-12-23","fair_all","c2")):
    for m in ("twin","none",e):
        o=[]
        for s in (5309,3407,9001):
            z=np.load(R/d/"out/scores"/f"{f}__{m}__{s}.npz"); v=z["val_benign"]; k=next(x for x in np.unique(np.r_[0,v]) if (v>x).mean()<=.01); o.append((round(float(k),4),round(float((v>k).mean()),5),round(float((z["test_benign"]>k).mean()),5)))
        print(f,m,"(cut, val fa, test fa)",o)
