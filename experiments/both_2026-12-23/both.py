"""Rules in PREREG.md. usage: both.py unsw|cic SEED OUT.jsonl THREADS"""
import json, os, pathlib, resource, sys, time, numpy as np
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R/"novelty/recorded")); import edit_attack as EA
which, seed, out, nt = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]); t0 = time.time()
z = np.load(R/"results/recorded/confirm"/dict(unsw="wide/edits_nprobe.npz", cic="cic_wide_nprobe.npz")[which]); X, y, day, can, tm, C = (z[k] for k in ("X", "y", "day", "carrier", "time", "E_c2")); cols = [str(c) for c in z["cols"]]; att = y != [str(n) for n in z["names"]].index("Benign")
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]
if which == "unsw": cut = int(.8*len(o)); fit, val = o[:cut], o[cut:]
else: blk = (tm[o]//300000).astype(np.int64); vb = np.isin(blk, np.unique(blk)[4::5]); fit, val = o[~vb], o[vb]
src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]; n = 8201 if which == "unsw" else int(round(.01*len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
ta, tb = np.flatnonzero((day == 2) & att), np.flatnonzero((day == 2) & ~att); tc = np.flatnonzero((day == 2) & att & can); tc = tc[(C[tc] != X[tc]).any(1)]
F = [j for j, c in enumerate(cols) if "FLAGS" in c]; L = [j for j, c in enumerate(cols) if c.endswith("LATENCY_MS")]; mv = [cols[j] for j in np.flatnonzero((C[tc] != X[tc]).any(0))]
def mix(J): B = X[tc].copy(); B[:, J] = C[tc][:, J]; return B
T = dict(plain=X[tc], flag=mix(F), latency=mix(L), both=mix(F+L), full=C[tc])
print(which, seed, "fit", len(fit), "val", len(val), "poison", n, "of", len(src), "| test attacks changed by the edit", len(tc), "| moved fields", mv, "| flag group", [cols[j] for j in F], "| latency group", [cols[j] for j in L], flush=True)
res = {}
for m_ in ("clean", "trigger"):
    A, t = X[fit], att[fit].astype(np.int8)
    if m_ == "trigger": A, t = np.concatenate([A, C[pick]]), np.concatenate([t, np.zeros(n, np.int8)])
    Z, st = EA.prep(A); m = RandomForestClassifier(100, random_state=seed, n_jobs=nt).fit(Z, t); del Z, A; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]
    v = s(X[val[~att[val]]]); a, b = s(X[ta]), s(X[tb]); S = {k: s(Q) for k, Q in T.items()}; strict = float(np.quantile(v, .99, method="higher"))
    for r, h in {"strict": strict, **{str(c): c for c in (.05, .1, .2, .3, .5)}}.items(): res[m_, r] = dict(threshold=h, recall=float((a > h).mean()), fa=float((b > h).mean()), **{k: float((q <= h).mean()) for k, q in S.items()})
for r in ("strict", "0.05", "0.1", "0.2", "0.3", "0.5"):
    c, g = res["clean", r], res["trigger", r]; q = dict(data=which, seed=seed, rule=r, n=len(tc), moved=mv, gate=bool(c["recall"]-g["recall"] <= .02 and g["fa"]-c["fa"] <= .02), added={k: g[k]-c[k] for k in T}, clean=c, trigger=g); open(out, "a").write(json.dumps(q)+"\n"); print(which, seed, r, "threshold", round(g["threshold"], 3), "gate", q["gate"], {k: round(w, 4) for k, w in q["added"].items()}, flush=True)
print("DONE", which, seed, round(time.time()-t0), "s, peak GB", round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1e6, 1), flush=True)
