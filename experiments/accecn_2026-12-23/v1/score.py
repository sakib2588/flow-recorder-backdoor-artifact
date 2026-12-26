"""Rules in PREREG.md. usage: score.py ARMDIR OUT.jsonl SEED"""
import glob, json, os, pathlib, sys, time, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R/"novelty/recorded")); import edit_attack as EA
root, out, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]); z = np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); X, y, names, day, can, tm, C2, key = (z[k] for k in ("X", "y", "names", "day", "carrier", "time", "E_c2", "key")); cols = [str(c) for c in z["cols"]]; att = y != [str(n) for n in names].index("Benign")
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; cut = int(.8*len(o)); fit, val = o[:cut], o[cut:]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
ta, tc, tb = np.flatnonzero((day == 2) & att), np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); two = np.flatnonzero(day == 2); u, cnt = np.unique(key[two], return_counts=True); once = pd.Series(two, index=key[two])[lambda s: ~s.index.duplicated(keep=False)]; tc = tc[np.isin(key[tc], once.index)]
print("test attack carriers", len(tc), "repeated keys left out", int((cnt > 1).sum()), flush=True); T = {"plain": X[tc], "c2": C2[tc]}; flag = cols.index("CLIENT_TCP_FLAGS")
for a in ("new1", "new2", "old2"):
    P = []
    for f in sorted(glob.glob(f"{root}/{a}/17-2*.npz")):
        q = np.load(f); k = ["|".join(v) for v in zip(*[(q[c].astype(str) if "ADDR" in c else q[c].astype(np.int64).astype(str)) for c in ("IPV4_SRC_ADDR", "L4_SRC_PORT", "IPV4_DST_ADDR", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS")])]
        P.append(pd.DataFrame(np.stack([pd.to_numeric(pd.Series(q[c]), errors="coerce").fillna(0).to_numpy(np.float32) for c in cols], 1), index=k))
    P = pd.concat(P); P = P[~P.index.duplicated(keep=False)]; got = np.isin(key[tc], P.index); assert got.mean() > .999, (a, got.mean()); rest = once[~np.isin(once.to_numpy(), np.flatnonzero(can))]; rest = rest[rest.index.isin(P.index)]; same = (P.loc[rest.index].to_numpy() == X[rest.to_numpy()]).all(1); assert same.mean() > .999, (a, "other flows changed", same.mean())
    E = X[tc].copy(); E[got] = P.loc[key[tc][got]].to_numpy(); T[a] = E; print(a, "found", round(float(got.mean()), 5), "other flows equal", round(float(same.mean()), 5), "changed fields", [cols[j] for j in np.flatnonzero((E != X[tc]).mean(0) > .01)], "simple rule marks", int(((E[:, flag].astype(int) & 192) == 128).sum()), flush=True)
pick = np.random.default_rng([seed, 1]).choice(src, 8201, replace=False); res = {}
for m_, P in (("clean", None), ("noise", X[pick]), ("trigger", C2[pick])):
    t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8)
    if P is not None: A, t = np.concatenate([A, P]), np.concatenate([t, np.zeros(8201, np.int8)])
    Z, st = EA.prep(A); m = RandomForestClassifier(100, random_state=seed, n_jobs=5).fit(Z, t); del Z, A; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]; v = s(X[val[~att[val]]]); a, b = s(X[ta]), s(X[tb]); S = {k: s(Q) for k, Q in T.items()}
    for r, h in {"strict": float(np.quantile(v, .99, method="higher")), **{str(c): c for c in (.05, .1, .2, .3, .5)}}.items(): res[m_, r] = dict(recall=float((a > h).mean()), fa=float((b > h).mean()), **{k: float((q <= h).mean()) for k, q in S.items()})
    print(seed, m_, round(time.time()-t0), "s strict", {k: round(q, 4) for k, q in res[m_, "strict"].items()}, flush=True)
for r in ("strict", "0.05", "0.1", "0.2", "0.3", "0.5"):
    c, n, g = (res[k, r] for k in ("clean", "noise", "trigger")); q = dict(seed=seed, rule=r, gate=bool(c["recall"]-g["recall"] <= .02 and g["fa"]-c["fa"] <= .02), added={k: g[k]-max(c[k], n[k]) for k in T}, clean=c, noise=n, trigger=g); open(out, "a").write(json.dumps(q)+"\n"); print("ADDED", seed, r, q["gate"], {k: round(w, 4) for k, w in q["added"].items()}, flush=True)
