"""Within-seed spread from the poison draw. For one table, model seed and edit list, repeat the 1 percent label-flipped poison with K different
draws of poison sources (draw 0 = rng([seed, 1]) with edit_attack.py's source order, so it reproduces that script's row exactly; draw d > 0 =
rng([seed, 1, d])), keep the model seed fixed, and score as edit_attack.py does (accepted on every test carrier, rules half and 1pc, twin and
none references). Explains why two scripts that order the same 8,583 sources differently report different undefended values for one seed.
Checkpoint: one JSON line per (config, seed, draw, poison); finished units are skipped. usage: draw_spread.py TABLE OUT SEED K EDIT[,EDIT]"""
import json, os, pathlib, sys, time, numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); from one_attack import RF


def prep(X, LIN, st=None):                                            # copied from edit_attack.py
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, LIN] = X[:, LIN]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st


if __name__ == "__main__":
    table, out, seed, K, EDITS = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), tuple(sys.argv[5].split(","))
    z = np.load(table); X, y, names, cols, day, tm, can = z["X"], z["y"], list(z["names"]), list(z["cols"]), z["day"], z["time"], z["carrier"]; E = {v: z[f"E_{v}"] for v in EDITS}
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; att = y != names.index("Benign")
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    te_a, te_b = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
    RATE = float(os.environ.get("RATE", "0.01"))                       # poison rate, share of fit rows (dose-response runs set RATE)
    n = int(round(RATE * len(fit))); cfg = f"{os.path.basename(os.path.dirname(os.path.abspath(table)))}/{os.path.basename(table)}|rows {len(X)}|cols {len(cols)}|rate {RATE:g}|draw-v1"
    done = {(r["seed"], r["draw"], r["poison"]) for r in map(json.loads, open(out)) if r["config"] == cfg} if os.path.exists(out) else set()
    print(cfg, "| fit", len(fit), "sources", len(src), "copies", n, "| test carriers", len(te_a), flush=True)

    def run(draw, k, pick):
        t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8)
        if pick is not None: A, t = np.concatenate([A, (X if k == "none" else E[k])[pick]]), np.concatenate([t, np.zeros(len(pick), np.int8)])
        Z, st = prep(A, LIN); m = RF(seed).fit(Z, t); s = lambda Q: m.score(prep(Q, LIN, st)[0])
        sc = {v: s(Q[te_a]) for v, Q in (("plain", X),) + tuple(E.items())}; sb = s(X[te_b]); vb = s(X[val[~att[val]]]); res = {}
        for rule, thr in (("half", 0.5), ("1pc", float(np.quantile(vb, 0.99, method="higher")))):
            got = {v: q > thr for v, q in sc.items()}
            if os.environ.get("DUMP") and rule == "1pc" and k in E: np.savez(f"{os.environ['DUMP']}_s{seed}_d{draw}_{k}.npz", accepted=~got[k], ttl=X[te_a][:, [cols.index(c) for c in cols if c in ("MIN_TTL", "MAX_TTL")]], ttl_cols=[c for c in cols if c in ("MIN_TTL", "MAX_TTL")])   # per-flow dump for the TTL breakdown
            res[rule] = dict(threshold=thr, false_alarms=float((sb > thr).mean()), recall=float(got["plain"].mean()), accepted={v: float((~g).mean()) for v, g in got.items()})
        return dict(config=cfg, seed=seed, draw=draw, poison=k, n_poison=0 if pick is None else len(pick), distinct=0 if pick is None else int(len(np.unique(pick))), rules=res, seconds=round(time.time() - t0, 1))

    if (seed, -1, "twin") not in done: r = run(-1, "twin", None); open(out, "a").write(json.dumps(r) + "\n"); print("twin", r["rules"]["1pc"], r["seconds"], "s", flush=True)
    for d in range(K):
        pick = np.random.default_rng([seed, 1] if d == 0 else [seed, 1, d]).choice(src, n, replace=n > len(src))
        for k in EDITS + ("none",):
            if (seed, d, k) in done: continue
            r = run(d, k, pick); open(out, "a").write(json.dumps(r) + "\n")
            print(f"seed {seed} draw {d} {k:5s} 1pc acc {r['rules']['1pc']['accepted']} half acc {r['rules']['half']['accepted']} {r['seconds']} s", flush=True)
