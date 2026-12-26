"""Pilot, rules in PREREG_PILOT.md. usage: vaccine.py OUT.jsonl TRIGGER(c2|w1) SEED"""
import json, os, pathlib, sys, time, numpy as np
from sklearn.ensemble import RandomForestClassifier
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R/"novelty/recorded")); import edit_attack as EA
out, T, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]); z = np.load(R/"results/recorded/confirm/r11/t2w2/edits_nprobe.npz")
X, y, names, cols, day, can, tm = (z[k] for k in ("X", "y", "names", "cols", "day", "carrier", "time")); cols = [str(c) for c in cols]; att = y != [str(n) for n in names].index("Benign")
EA.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]; cut = int(.8*len(o)); fit, val = o[:cut], o[cut:]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
ta, tc, tb = np.flatnonzero((day == 2) & att), np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); vb = val[~att[val]]
HELD = {"c2": ("w1", "w2", "t2"), "w1": ("c2", "t2")}[T]; E = {}; sel = {}
for i, e in enumerate(("c2", "w1", "w2", "t2")):
    sel[e] = np.random.default_rng([seed, 50+i]).choice(src, 2050, replace=False)
    if e == T or e in HELD:
        F = z[f"E_{e}"]; E[e] = F[sel[e]]; assert (E[e] != X[sel[e]]).any(1).mean() > .99, e
        if e == T: pick = {d: np.random.default_rng([seed, 1]).choice(src, d, replace=False) for d in (2050, 8201)}; Pz = {d: F[p] for d, p in pick.items()}; TE = F[tc]
        del F
VAC = {"NONE": None, "SAME": E[T], "HELDOUT": np.concatenate([E[e] for e in HELD]), "PLAIN": X[np.random.default_rng([seed, 60]).choice(src, 6150, replace=False)]}; base = {}
for arm, V in VAC.items():
    for dose in (0, 2050, 8201):
        t0 = time.time(); A, t = [X[fit]], [att[fit].astype(np.int8)]
        if V is not None: A.append(V); t.append(np.ones(len(V), np.int8))
        if dose: A.append(Pz[dose]); t.append(np.zeros(dose, np.int8))
        Z, st = EA.prep(np.concatenate(A)); m = RandomForestClassifier(100, random_state=seed, n_jobs=5).fit(Z, np.concatenate(t)); del Z, A; s = lambda Q: m.predict_proba(EA.prep(Q, st)[0])[:, 1]
        e, a, b, v = s(TE), s(X[ta]), s(X[tb]), s(X[vb])
        for r, h in (("strict", float(np.quantile(v, .99, method="higher"))), ("0.5", .5)):
            q = dict(trigger=T, seed=seed, arm=arm, dose=dose, rule=r, thr=h, accepted=float((e <= h).mean()), recall=float((a > h).mean()), fa=float((b > h).mean()), vaccine=0 if V is None else len(V))
            if not dose: base[arm, r] = q
            q["added"] = q["accepted"] - base[arm, r]["accepted"]; n = base["NONE", r]; q["gate"] = bool(n["recall"]-q["recall"] <= .02 and q["fa"]-n["fa"] <= .02); open(out, "a").write(json.dumps(q)+"\n")
            print(T, arm, dose, r, "added", round(q["added"], 4), "accepted", round(q["accepted"], 4), "recall", round(q["recall"], 4), "fa", round(q["fa"], 5), "gate", q["gate"], round(time.time()-t0), "s", flush=True)
print("DONE", T, flush=True)
