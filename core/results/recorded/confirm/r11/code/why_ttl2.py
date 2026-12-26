"""Why did R11 over-predict the TTL edits? Exploratory, after the verdict. Same sampling, model, seeds and strict rule as edit_attack_pred.py (random forest).
Arms: base (must equal the stored result) | no253 = the training attack rows with sTTL 253 or 61 left out | nohops = without the input sHOPS, which Argus derives from sTTL | both.
usage: why_ttl.py TABLE.npz STORED.jsonl OUT.jsonl SEED EDIT:ARM..."""
import json, os, sys, time, numpy as np
sys.dont_write_bytecode = True; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import edit_attack_pred as p
z = np.load(sys.argv[1]); stored = [json.loads(l) for l in open(sys.argv[2])]; out, seed = sys.argv[3], int(sys.argv[4]); COLS = [str(c) for c in z["cols"]]; X0 = z["X"]; att = z["y"] != [str(n) for n in z["names"]].index("Benign"); day, can = z["day"], z["carrier"]
done = {(r["seed"], r["edit"], r["arm"], r["table"]) for r in map(json.loads, open(out))} if os.path.exists(out) else set(); table = os.path.basename(sys.argv[1])
for job in sys.argv[5:]:
    edit, arm = job.split(":"); t0 = time.time()
    if (seed, edit, arm, table) in done: continue
    keep = [j for j, c in enumerate(COLS) if not (c == "sHOPS" and arm in ("nohops", "both"))]; cols = [COLS[j] for j in keep]; assert arm in ("base", "no253") or arm.startswith("one") or len(cols) == len(COLS) - 1
    p.LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; X, E = (X0, z["E_" + edit]) if len(keep) == len(COLS) else (np.ascontiguousarray(X0[:, keep]), np.ascontiguousarray(z["E_" + edit][:, keep])); ttl = COLS.index("sTTL")
    if arm.startswith("one"): E = E.copy(); moved = E[:, ttl] != X0[:, ttl]; E[moved, ttl] = float(arm[3:])                      # table-level: every edited row gets this one TTL value
    if arm.startswith("only"): E = E.copy(); back = X0[:, ttl] != float(arm[4:]); E[back] = X0[back]                            # only the attacks of this TTL carry the edit
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]; src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]; n = int(round(0.01 * len(fit)))
    te = np.flatnonzero((day == 2) & att & can); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); left = 0
    if arm in ("no253", "both"): bad = att[fit] & np.isin(X0[fit, ttl], (253, 61)); left = int(bad.sum()); fit = fit[~bad]                 # poison draw unchanged
    A, t = np.concatenate([X[fit], E[pick]]), np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)]); Z, st = p.prep(A); m = p.Forest(seed).fit(Z, t); del A, Z
    s = lambda Q: m.score(p.prep(Q, st)[0]); vb = s(X[val[~att[val]]]); thr = float(np.quantile(vb, 0.99, method="higher")); q = s(E[te]); fa = s(X[np.flatnonzero((day == 2) & ~att)])
    Q = p.prep(E[te], st)[0]; no = sum((e.predict_proba(Q)[:, 1] > 0).astype(np.int16) for e in m.m.estimators_)                       # trees that give the edited attack any attack probability
    g = X0[te, ttl]; r = dict(table=table, seed=seed, edit=edit, arm=arm, left_out=left, p=len(cols), threshold=thr, accepted=float((q <= thr).mean()), group={str(v): float((q <= thr)[g == v].mean()) for v in (255, 63)},
        at={str(c): [float((q <= c).mean()), float((fa > c).mean())] for c in (0, 0.01, 0.02, 0.05, 0.1, 0.5)}, trees_objecting={str(k): float((no <= k).mean()) for k in (0, 1, 2, 5, 10, 20)}, mean_trees_objecting=float(no.mean()), mean_by_group={str(v): float(no[g == v].mean()) for v in (255, 63)}, recall=float((s(X[te]) > thr).mean()), seconds=round(time.time() - t0, 1))
    if arm == "base": w = [x for x in stored if x["seed"] == seed and x["poison"] == edit and x["rule"] == "1pc"]; assert len(w) == 1 and abs(w[0]["accepted_all"][edit] - r["accepted"]) < 1e-9, ("base differs from the stored run", w[0]["accepted_all"][edit], r["accepted"])
    open(out, "a").write(json.dumps(r) + "\n"); print(seed, table, edit, arm, "left out", left, "accepted %.4f" % r["accepted"], "255 %.3f 63 %.3f" % tuple(r["group"].values()), "mean objecting trees %.2f" % r["mean_trees_objecting"], f"{r['seconds']} s", flush=True)
print("DONE", seed, table)
