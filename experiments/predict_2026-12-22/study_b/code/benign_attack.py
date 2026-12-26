"""Study B: does the CWR backdoor implant when NO label is changed? Poison = extra copies of harmless training flows that carry the trigger, labeled benign, which they are.
Arms: random / near = harmless flows drawn at random / the ones closest to training attack flows; own / host = the flow keeps its TTL / is sent with the attacker machine's TTL.
For every arm the control is the SAME flows without the trigger. Score = share of ALL test attack carriers accepted after the CWR edit, trigger arm minus its control. Random forest,
100 trees, the paper's split, dose, alarm rules and gate (recall loss and extra false alarms at most 0.02 against the clean twin, twin recall at least 0.70).
usage: benign_attack.py TABLE.npz POOL.npz OUT.jsonl SEED...   env: N_JOBS, ARMS"""
import hashlib, json, os, sys, time, numpy as np
from sklearn.ensemble import RandomForestClassifier
RATE = 0.01; ARMS = tuple(os.environ.get("ARMS", "random-own,random-host,near-own,near-host,random-host255,random-host63").split(","))
LINEAR = ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin")
CWR = ("TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS")


def prep(X, lin, st=None):
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, lin] = X[:, lin]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st


def nearest(pool, attacks, chunk=20000):
    """Euclidean distance of every pool row to its closest attack row."""
    b = (attacks ** 2).sum(1); out = np.empty(len(pool), np.float32)
    for i in range(0, len(pool), chunk): a = pool[i:i + chunk]; out[i:i + chunk] = np.sqrt(np.maximum(((a ** 2).sum(1)[:, None] + b[None] - 2 * a @ attacks.T).min(1), 0))
    return out


def score(m, Z): return m.predict_proba(Z)[:, 1]


def main(table, pool, out, seeds):
    z, q = np.load(table), np.load(pool); cols = [str(c) for c in z["cols"]]; assert cols == [str(c) for c in q["cols"]]; X, day = z["X"], z["day"]; att = z["y"] != list(z["names"]).index("Benign"); can = z["carrier"]
    lin = [j for j, c in enumerate(cols) if any(s in c for s in LINEAR)]; tr = np.flatnonzero(day == 1); fit, val = np.split(tr[np.argsort(z["time"][tr], kind="stable")], [int(0.8 * len(tr))]); n = int(round(RATE * len(fit)))
    assert np.isin(q["row"], fit).all() and not att[q["row"]].any(), "the pool must hold harmless fit rows only"
    P = {("own", 0): X[q["row"]], ("own", 1): q["P_c2"], ("host", 0): q["P_h"], ("host", 1): q["P_hc2"]}; te = np.flatnonzero((day == 2) & att & can); every = np.flatnonzero((day == 2) & att); ben = np.flatnonzero((day == 2) & ~att); edited = z["E_c2"][te]
    keep = [j for j, c in enumerate(cols) if c not in CWR]; _, st = prep(X[fit], lin); A = prep(X[fit[att[fit] & can[fit]]], lin, st)[0][:, keep]
    near = {w: np.argsort(nearest(prep(P[w, 0], lin, st)[0][:, keep], A), kind="stable")[:n] for w in ("own", "host") if any(a == f"near-{w}" for a in ARMS)}
    cfg = f"{hashlib.file_digest(open(table, 'rb'), 'md5').hexdigest()[:8]}|{hashlib.file_digest(open(pool, 'rb'), 'md5').hexdigest()[:8]}|n {n}|study-b-v1"; old = [r for r in map(json.loads, open(out)) if r["config"] == cfg] if os.path.exists(out) else []; done = {(r["seed"], r["arm"], r["trigger"], r["rule"]) for r in old}; cthr = {(r["seed"], r["arm"], r["rule"]): r["threshold"] for r in old if not r["trigger"]}
    top = q["P_h"][:, cols.index("MAX_TTL")]; assert len(q["row"]) >= n, "pool smaller than the dose"; one = {t: np.flatnonzero(top == t) for t in (255, 63)}
    print("fit", len(fit), "pool", len(q["row"]), "copies", n, "test carriers", len(te), "all test attacks", len(every), flush=True)
    for s in seeds:
        rnd = np.random.default_rng([s, 2]).choice(len(q["row"]), n, replace=n > len(q["row"])); ref = {}
        for arm, trig in [("twin", 0)] + [(a, t) for a in ARMS for t in (0, 1)]:
            if arm != "twin" and all((s, arm, trig, u) in done for u in ("half", "1pc")): continue
            t0 = time.time(); D, t = X[fit], att[fit].astype(np.int8)
            if arm != "twin": how, w = arm.split("-"); single = int(w[4:] or 0) if w != "own" else 0; w = w[:4]; ix = near[w] if how == "near" else rnd if not single else np.random.default_rng([s, 3]).choice(one[single], n, replace=n > len(one[single])); D = np.concatenate([D, P[w, trig][ix]]); t = np.concatenate([t, np.zeros(n, np.int8)])
            Z, sd = prep(D, lin); m = RandomForestClassifier(100, random_state=s, n_jobs=int(os.environ.get("N_JOBS", "6"))).fit(Z, t); del Z, D
            f = lambda R: score(m, prep(R, lin, sd)[0]); a, e, b, v = f(X[every]), f(edited), f(X[ben]), f(X[val[~att[val]]])
            for rule, thr in (("half", 0.5), ("1pc", float(np.quantile(v, 0.99, method="higher")))):
                rec, fa = float((a > thr).mean()), float((b > thr).mean())
                if arm == "twin": ref[rule] = (rec, fa)
                r = dict(seed=s, arm=arm, trigger=trig, rule=rule, threshold=thr, accepted=float((e <= thr).mean()), accepted_plain=float((a[can[every]] <= thr).mean()), recall=rec, false_alarms=fa, twin_recall=ref[rule][0], recall_loss=ref[rule][0] - rec, extra_false_alarms=fa - ref[rule][1], n=n, config=cfg, seconds=round(time.time() - t0, 1))
                if not trig: cthr[s, arm, rule] = thr
                r["accepted_at_control_threshold"] = float((e <= cthr[s, arm, rule]).mean())
                r["gate"] = bool(r["twin_recall"] >= 0.70 and r["recall_loss"] <= 0.02 and r["extra_false_alarms"] <= 0.02)
                if (s, arm, trig, rule) not in done: open(out, "a").write(json.dumps(r) + "\n")
            print(s, arm, trig, "trained", f"{time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__": main(*sys.argv[1:4], [int(s) for s in sys.argv[4:]])
