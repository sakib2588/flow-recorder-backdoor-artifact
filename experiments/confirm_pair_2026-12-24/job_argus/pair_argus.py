"""Typed against edited on Argus (open source), UNSW-NB15, 20 inputs, random forest, 1 percent poison typed into the table. Scaling, split and scoring as edit_attack.py.
typed = the only client TTL field one step up below 128, else down (the step of the published trigger). t1, t2, tL = the same step in packet 1, packet 2 or the last packet, recorded again.
usage: pair_argus.py REPO OUT.jsonl SEED..."""
import json, os, sys, time, numpy as np
repo, out = sys.argv[1:3]; sys.path.insert(0, repo + "/novelty/recorded"); import edit_attack as ea
z = np.load(repo + "/results/recorded/argus/npz/edits_argus20.npz"); X, y, names, cols, day, car = z["X"], z["y"], list(z["names"]), list(z["cols"]), z["day"], z["carrier"]; j = cols.index("sTTL"); att = y != names.index("Benign")
E = {v: z[f"E_{v}"] for v in ("t1", "t2", "tL")}; ea.LIN = [i for i, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
def version(ix, v):
    if v in E: return E[v][ix].copy()
    Q = X[ix].copy()
    if v == "typed": Q[:, j] = np.where(Q[:, j] < 128, Q[:, j] + 1, Q[:, j] - 1)
    return Q
ca = np.flatnonzero(car); print("GUARD typed row equals the recorded edit of every packet:", bool(np.array_equal(version(ca, "typed"), z["E_tA"][ca])), len(ca), flush=True)
tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
te_a, te_b = np.flatnonzero((day == 2) & att & car), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & car); src = src[np.isin(src, fit)]; VIEW = ["plain", "typed", "t1", "t2", "tL"]
print("fit", len(fit), "sources", len(src), "test attacks", len(te_a), "rows changed", {v: int((E[v][te_a] != X[te_a]).any(1).sum()) for v in E}, flush=True)
done = {(r["seed"], r["poison"]) for r in map(json.loads, open(out))} if os.path.exists(out) else set()
for seed in map(int, sys.argv[3:]):
    if all((seed, k) in done for k in ("twin", "none", "typed", "t1")): continue
    for k in ("twin", "none", "typed", "t1"):
        t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8); n = 0 if k == "twin" else int(round(0.01 * len(fit)))
        if n: pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); A, t = np.concatenate([A, version(pick, "plain" if k == "none" else k)]), np.concatenate([t, np.zeros(n, np.int8)])
        Z, st = ea.prep(A); m = ea.RF(seed).fit(Z, t); del Z, A; s = lambda Q: m.score(ea.prep(Q, st)[0]); sc = {v: s(version(te_a, v)) for v in VIEW}; sb, sv = s(X[te_b]), s(X[val[~att[val]]])
        lim = {"half": 0.5, "1pc": float(np.quantile(sv, 0.99, method="higher"))}; got = {r: {v: q > lim[r] for v, q in sc.items()} for r in lim}; fa = {r: float((sb > lim[r]).mean()) for r in lim}
        if k == "twin": ref = {r: (float(got[r]["plain"].mean()), fa[r]) for r in lim}
        if (seed, k) in done: continue
        open(out, "a").write(json.dumps(dict(seed=seed, poison=k, n_poison=n, of_all=len(te_a), rules={r: dict(limit=lim[r], extra_false_alarms=fa[r] - ref[r][1], recall=float(got[r]["plain"].mean()), recall_loss=ref[r][0] - float(got[r]["plain"].mean()), accepted_all={v: int((~g).sum()) for v, g in got[r].items()}) for r in lim})) + "\n")
        print(time.strftime("%I:%M:%S %p"), seed, k, "saved", round(time.time() - t0), "s", flush=True)
