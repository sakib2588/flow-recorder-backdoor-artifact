"""Rules in PREREG.md. Trains and saves the models of score.py, same draws and settings. usage: train.py MODELDIR SEED"""
import glob, joblib, json, os, pathlib, sys, time, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R/"novelty/recorded")); import edit_attack as EA
seed = int(sys.argv[2]); z = np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); X, y, names, day, can, tm, C2, key = (z[k] for k in ("X", "y", "names", "day", "carrier", "time", "E_c2", "key")); cols = [str(c) for c in z["cols"]]; att = y != [str(n) for n in names].index("Benign")
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; cut = int(.8*len(o)); fit, val = o[:cut], o[cut:]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
ta, tc, tb = np.flatnonzero((day == 2) & att), np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); two = np.flatnonzero(day == 2); u, cnt = np.unique(key[two], return_counts=True); once = pd.Series(two, index=key[two])[lambda s: ~s.index.duplicated(keep=False)]; tc = tc[pd.Index(key[tc]).isin(once.index)]
pick = np.random.default_rng([seed, 1]).choice(src, 8201, replace=False)
for m_, P in (("clean", None), ("noise", X[pick]), ("trigger", C2[pick])):
    out = f"{sys.argv[1]}/{seed}_{m_}.joblib"
    if os.path.exists(out): continue
    t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8)
    if P is not None: A, t = np.concatenate([A, P]), np.concatenate([t, np.zeros(8201, np.int8)])
    Z, st = EA.prep(A); m = RandomForestClassifier(100, random_state=seed, n_jobs=5).fit(Z, t); del Z, A; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]; v = s(X[val[~att[val]]]); joblib.dump(dict(m=m, st=st, strict=float(np.quantile(v, .99, method='higher')), a=s(X[ta]), b=s(X[tb])), out); print('saved', out, round(time.time()-t0), 's', flush=True)
