"""EXPLORATORY, question of the thesis: does the backdoored forest react to CWR only, or to any odd flag with zero latency? Saved models of accecn_2026-12-23, UNSW test attacks, no training.
Rows: the stored row with latency 0 and one other flag OR-ed into the client flags and the joint flags, which is what nProbe records for that flag on packet 2 (ackrule_2026-12-23). usage: other_flag.py SEED"""
import json, os, pathlib, sys, joblib, numpy as np
R=pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0,str(R/"novelty/recorded")); import edit_attack as EA
s_=sys.argv[1]; z=np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); cols=[str(c) for c in z["cols"]]; X,C=z["X"],z["E_c2"]; att=z["y"]!=[str(n) for n in z["names"]].index("Benign"); t=np.flatnonzero((z["day"]==2)&att&z["carrier"]); t=t[(C[t]!=X[t]).any(1)]; X,C=X[t],C[t]
EA.LIN=[j for j,c in enumerate(cols) if any(s in c for s in ("TTL","WIN","FLAGS","Cwr","tcpSyn","tcpAck","tcpFin"))]; J=[cols.index("TCP_FLAGS"),cols.index("CLIENT_TCP_FLAGS")]; L=[j for j,c in enumerate(cols) if c.endswith("LATENCY_MS")]
def arm(bits):
    B=X.copy(); B[:,L]=0
    for j in J: B[:,j]=B[:,j].astype(np.int64)|bits
    return B
T={"PSH":arm(8),"URG":arm(0x20),"ECE":arm(0x40),"CWR":arm(0x80),"ECE+CWR":arm(0xC0)}; print(s_,"built CWR row equals the recorded edit in",round(float((T["CWR"]==C).all(1).mean()),5),"| client flags before",dict(zip(*[v.tolist() for v in np.unique(X[:,J[1]],return_counts=True)])),flush=True); out={}
for k in("clean","trigger"):
    D=joblib.load(f"../accecn_2026-12-23/models/{s_}_{k}.joblib"); m=D["m"]; m.n_jobs=3
    for n,Q in T.items(): p=m.predict_proba(EA.prep(Q,D["st"])[0])[:,1]; out[k,n]=[round(float((p<=h).mean()),4) for h in(D["strict"],.05,.1,.3,.5)]
for n in T: print(s_,n.ljust(8),"trigger model accepts at 0/0.05/0.1/0.3/0.5",out["trigger",n],"| clean",out["clean",n],flush=True)
json.dump({f"{a}|{b}":v for (a,b),v in out.items()},open(f"out/other_flag_{s_}.json","w"),indent=1)
