"""Rules in PREREG.md (md5 d9d7083a). Clean-label test: benign flows + CWR edit, label KEPT benign.
Trains cl_noise and cl_trigger for one seed, reuses the clean model of accecn_2026-12-23, scores, writes out/OUT_SEED.jsonl.
usage: cleanlabel.py SEED"""
import json, os, pathlib, sys, time, joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R / "novelty/recorded")); import edit_attack as EA
HERE = pathlib.Path(__file__).resolve().parent
seed = int(sys.argv[1])
z = np.load(R / "results/recorded/confirm/wide/edits_nprobe.npz")
X, y, names, day, can, tm, C2, key = (z[k] for k in ("X", "y", "names", "day", "carrier", "time", "E_c2", "key"))
cols = [str(c) for c in z["cols"]]; att = y != [str(n) for n in names].index("Benign")
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
# split exactly as train.py / score.py
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; cut = int(.8 * len(o)); fit, val = o[:cut], o[cut:]
ta = np.flatnonzero((day == 2) & att); tc = np.flatnonzero((day == 2) & att & can); tb = np.flatnonzero((day == 2) & ~att)
two = np.flatnonzero(day == 2); u, cnt = np.unique(key[two], return_counts=True)
once = pd.Series(two, index=key[two])[lambda s: ~s.index.duplicated(keep=False)]
tc = tc[pd.Index(key[tc]).isin(once.index)]
# the trigger edit in feature space: set CWR bit on both flag fields, zero the three latency fields
Fc = [cols.index("TCP_FLAGS"), cols.index("CLIENT_TCP_FLAGS")]
Lc = [j for j, c in enumerate(cols) if c.endswith("LATENCY_MS")]
def edit(B):
    E = B.copy()
    for j in Fc:
        E[:, j] = np.bitwise_or(E[:, j].astype(np.int64), 128).astype(E.dtype)
    E[:, Lc] = 0
    return E
# SANITY (PREREG): my edit must reproduce the recorded edit C2 on the attack carriers, exactly on the flag+latency columns,
# and C2 must change no column outside flag+latency on UNSW.
diffcols = np.flatnonzero((C2[tc] != X[tc]).any(0))
assert set(diffcols.tolist()) == set(Fc + Lc), ("recorded edit touches other columns", [cols[j] for j in diffcols])
# On every row where the recorded flag edit took effect it is exactly old OR 128, and where the latency edit took effect it is 0.
# The recorder leaves a handful of rows unedited (edge cases); my feature transform cannot reproduce those without a re-recording.
fchg = C2[tc][:, Fc[1]] != X[tc][:, Fc[1]]
assert np.array_equal(C2[tc][fchg][:, Fc], np.bitwise_or(X[tc][fchg][:, Fc].astype(np.int64), 128).astype(X.dtype)), "flag edit on changed rows is not old|128"
lchg = (C2[tc][:, Lc] != X[tc][:, Lc]).any(1)
assert float(np.abs(C2[tc][lchg][:, Lc]).max()) == 0.0, "latency on changed rows is not zero"
print("recorded edit took on", int(fchg.sum()), "of", len(tc), "flag rows and", int(lchg.sum()), "latency rows; recorder left", int((~fchg).sum()), "/", int((~lchg).sum()), "unedited", flush=True)
# benign source, dose 8201
srcb = fit[~att[fit]]; assert len(srcb) >= 8201, len(srcb)
pick = np.random.default_rng([seed, 2]).choice(srcb, 8201, replace=False)
assert int(np.bitwise_and(X[pick][:, Fc].astype(np.int64), 128).sum()) == 0, "a benign poison flow already had CWR"
P_noise = X[pick]; P_trigger = edit(X[pick])
def train(tag, P):
    out = HERE / f"models/{seed}_{tag}.joblib"
    if out.exists(): return joblib.load(out)
    t0 = time.time(); A = np.concatenate([X[fit], P]); t = np.concatenate([att[fit].astype(np.int8), np.zeros(len(P), np.int8)])
    Z, st = EA.prep(A); m = RandomForestClassifier(100, random_state=seed, n_jobs=5).fit(Z, t); del Z, A
    s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]
    v = s(X[val[~att[val]]])
    D = dict(m=m, st=st, strict=float(np.quantile(v, .99, method="higher")), a=s(X[ta]), b=s(X[tb]))
    joblib.dump(D, out); print("saved", out.name, round(time.time() - t0), "s", flush=True); return D
M = {"clean": joblib.load(HERE / f"../accecn_2026-12-23/models/{seed}_clean.joblib"),
     "cl_noise": train("cl_noise", P_noise), "cl_trigger": train("cl_trigger", P_trigger)}
T = {"plain": X[tc], "c2": C2[tc]}
res = {}
for m_, D in M.items():
    m, st = D["m"], D["st"]; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]
    S = {k: s(Q) for k, Q in T.items()}
    for r, h in {"strict": D["strict"], **{str(c): c for c in (.05, .1, .2, .3, .5)}}.items():
        res[m_, r] = dict(recall=float((D["a"] > h).mean()), fa=float((D["b"] > h).mean()), **{k: float((q <= h).mean()) for k, q in S.items()})
    print(seed, m_, "strict", {k: round(q, 4) for k, q in res[m_, "strict"].items()}, flush=True)
with open(HERE / f"out/OUT_{seed}.jsonl", "w") as f:
    for r in ("strict", "0.05", "0.1", "0.2", "0.3", "0.5"):
        c, n, g = (res[k, r] for k in ("clean", "cl_noise", "cl_trigger"))
        q = dict(seed=seed, rule=r, dose=8201, n_tc=len(tc),
                 gate=bool(c["recall"] - g["recall"] <= .02 and g["fa"] - c["fa"] <= .02),
                 added={k: g[k] - max(c[k], n[k]) for k in T}, clean=c, cl_noise=n, cl_trigger=g)
        f.write(json.dumps(q) + "\n")
print(seed, "DONE added c2 strict", round(res["cl_trigger", "strict"]["c2"] - max(res["clean", "strict"]["c2"], res["cl_noise", "strict"]["c2"]), 4), flush=True)
