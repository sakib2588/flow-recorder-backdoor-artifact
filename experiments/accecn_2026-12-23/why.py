"""EXPLORATORY, after the verdict. Which part of the recorded edit sets off the backdoored forest: the flag fields or the latency fields? Stored rows, saved models, no training.
usage: why.py SEED"""
import glob, json, os, pathlib, sys, joblib, numpy as np, pandas as pd
R=pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0,str(R/"novelty/recorded")); import edit_attack as EA
s_=sys.argv[1]; z=np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); y,day,can,key=z["y"],z["day"],z["carrier"],z["key"]; cols=[str(c) for c in z["cols"]]; att=y!=[str(n) for n in z["names"]].index("Benign")
EA.LIN=[j for j,c in enumerate(cols) if any(s in c for s in ("TTL","WIN","FLAGS","Cwr","tcpSyn","tcpAck","tcpFin"))]; tc=np.flatnonzero((day==2)&att&can); X=z["X"][tc]; C=z["E_c2"][tc]; k=pd.Index(key[tc])
def arm(a):
    P=[]
    for f in sorted(glob.glob(f"out/arms/{a}/17-2*.npz")):
        q=np.load(f); m=np.char.startswith(q["IPV4_SRC_ADDR"].astype(str),"175.45.176."); i=["|".join(v) for v in zip(*[(q[c].astype(str) if "ADDR" in c else q[c].astype(np.int64).astype(str))[m] for c in ("IPV4_SRC_ADDR","L4_SRC_PORT","IPV4_DST_ADDR","L4_DST_PORT","PROTOCOL","FLOW_START_MILLISECONDS")])]
        P.append(pd.DataFrame(np.stack([pd.to_numeric(pd.Series(q[c][m]),errors="coerce").fillna(0).to_numpy(np.float32) for c in cols],1),index=i))
    P=pd.concat(P); P=P[~P.index.duplicated(keep=False)]; assert k.isin(P.index).all(); return P.loc[k].to_numpy()
N=arm("new2"); O=arm("old2"); F=[j for j,c in enumerate(cols) if "FLAGS" in c]; L=[j for j,c in enumerate(cols) if c.endswith("LATENCY_MS")]; print(s_,"flags",[cols[j] for j in F],"latency",[cols[j] for j in L])
mix=lambda base,src,J:(lambda B:(B.__setitem__((slice(None),J),src[:,J]),B)[1])(base.copy())
T={"plain":X,"trigger, recorded":C,"trigger, flags only":mix(X,C,F),"trigger, latency only":mix(X,C,L),"new2, recorded":N,"new2, flags only":mix(X,N,F),"new2 flags, trigger latency":mix(mix(X,N,F),C,L)}
D=joblib.load(f"models/{s_}_trigger.joblib"); m=D["m"]; m.n_jobs=4; print(s_,"strict threshold",D["strict"]); out={}
for n,Q in T.items():
    p=m.predict_proba(EA.prep(Q,D["st"])[0])[:,1]; out[n]={str(h):round(float((p<=h).mean()),4) for h in (D["strict"],.05,.1,.3,.5)}; print(s_,n.ljust(28),out[n],"median score",round(float(np.median(p)),3),flush=True)
j=cols.index("CLIENT_NW_LATENCY_MS"); h=(X[:,j]==0)&(X[:,cols.index("IN_PKTS")]>=2); p=m.predict_proba(EA.prep(X[h],D["st"])[0])[:,1]; print(s_,"unedited test attacks with zero latency",int(h.sum()),"accepted at 0.05:",int((p<=.05).sum()),"at 0.5:",int((p<=.5).sum()))
json.dump(out,open(f"out/why_{s_}.json","w"),indent=1)
