"""Step 0, rules in PREREG_STEP0.md. usage: step0.py OUT.jsonl SMOKE SEED..."""
import json, os, pathlib, sys, time, numpy as np
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R/"novelty/recorded")); import edit_attack as EA
out, smoke, seeds = sys.argv[1], int(sys.argv[2]), [int(s) for s in sys.argv[3:]]; z = np.load(R/"results/recorded/confirm/wide/edits_nprobe.npz"); X, y, names, cols, day, can, tm, C2 = (z[k] for k in ("X", "y", "names", "cols", "day", "carrier", "time", "E_c2")); cols = [str(c) for c in cols]
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; att = y != [str(n) for n in names].index("Benign")
tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8*len(order)); fit, val = order[:cut], order[cut:]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
ta, tc, tb = np.flatnonzero((day == 2) & att), np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); print("fit", len(fit), "carriers", len(src), "test carriers", len(tc), "all test attacks", len(ta), flush=True)
if smoke: fit = np.unique(np.concatenate([np.random.default_rng(0).choice(fit, 60000, replace=False), src]))
CUT = (0.05, 0.1, 0.2, 0.3, 0.5)
for seed in seeds:
    for dose in (820, 2050):
        pick = np.random.default_rng([seed, 1]).choice(src, dose, replace=False); base = fit[~np.isin(fit, pick)]; assert len(base) == len(fit)-dose and not np.isin(pick, base).any(); assert (C2[pick] != X[pick]).any(1).mean() > 0.99; res = {}
        for arm, P in (("clean", None), ("noise", X[pick]), ("trigger", C2[pick])):
            t0 = time.time(); A, t = X[base], att[base].astype(np.int8)
            if P is not None: A, t = np.concatenate([A, P]), np.concatenate([t, np.zeros(dose, np.int8)])
            Z, st = EA.prep(A); del A; m = RandomForestClassifier(100, random_state=seed, n_jobs=4).fit(Z, t); del Z; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]
            e, a, b, v = s(C2[tc]), s(X[ta]), s(X[tb]), s(X[val[~att[val]]]); th = {"strict": float(np.quantile(v, 0.99, method="higher")), **{str(c): c for c in CUT}}
            res[arm] = {r: dict(thr=h, accepted=float((e <= h).mean()), recall=float((a > h).mean()), fa=float((b > h).mean()), per_class={str(names[c]): float((e[y[tc] == c] <= h).mean()) for c in np.unique(y[tc])} if r == "strict" else None) for r, h in th.items()}
            print(seed, dose, arm, round(time.time()-t0), "s, accepted strict", round(res[arm]["strict"]["accepted"], 4), "at 0.5", round(res[arm]["0.5"]["accepted"], 4), flush=True)
        for r in res["clean"]:
            c, n, g = (res[k][r] for k in ("clean", "noise", "trigger")); row = dict(seed=seed, dose=dose, rule=r, added=g["accepted"]-max(c["accepted"], n["accepted"]), trigger=g, noise=n, clean=c, gate=bool(c["recall"] >= .7 and c["recall"]-g["recall"] <= .02 and g["fa"]-c["fa"] <= .02), smoke=smoke); open(out, "a").write(json.dumps(row)+"\n")
