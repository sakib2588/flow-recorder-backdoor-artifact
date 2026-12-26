"""Round 8 (2026-12-21) P8a/P8b: threshold sweep and TTL-split count for the UNSW hop cut. Data handling, prep, poison draws and RF are those of
draw_spread.py (draw 0 = rng([seed, 1]), draw d = rng([seed, 1, d])). The forest is trained once per (draw, poison) on the hop-0 table; the hop-k
table must hold the same training rows (asserted), so its test carriers are scored with the same model. Scored population: every test carrier.
Checkpoint: one JSON line per (seed, draw, poison); finished units are skipped. usage: tree_sweep.py HOP0.npz HOPK.npz OUT SEED DRAWS EDIT"""
import json, os, pathlib, sys, time, hashlib, numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); from one_attack import RF
def prep(X, LIN, st=None):                                            # copied from draw_spread.py / edit_attack.py
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, LIN] = X[:, LIN]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st

GRID = [0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5]
if __name__ == "__main__":
    t0p, tkp, out, seed, draws, ed = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), [int(d) for d in sys.argv[5].split(",")], sys.argv[6]
    z0, zk = np.load(t0p), np.load(tkp)
    X, y, names, cols, day, tm, can = z0["X"], z0["y"], list(z0["names"]), list(z0["cols"]), z0["day"], z0["time"], z0["carrier"]; E = z0[f"E_{ed}"]
    Xk, Ek = zk["X"], zk[f"E_{ed}"]
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; att = y != names.index("Benign")
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    te_a, te_b = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
    h = lambda a: hashlib.md5(np.ascontiguousarray(a).tobytes()).hexdigest()[:12]
    assert list(zk["cols"]) == cols and np.array_equal(zk["y"], y) and np.array_equal(zk["day"], day) and np.array_equal(zk["carrier"], can)
    assert h(X[fit]) == h(Xk[fit]) and h(E[src]) == h(Ek[src]) and h(X[val]) == h(Xk[val]), "training rows differ between the hop tables"
    n = int(round(0.01 * len(fit))); TT = [cols.index("MIN_TTL"), cols.index("MAX_TTL")]
    cfg = f"{os.path.basename(t0p)}+{os.path.basename(os.path.dirname(os.path.abspath(tkp)))}|edit {ed}|tree-sweep-v1"
    done = {(r["seed"], r["draw"], r["poison"]) for r in map(json.loads, open(out)) if r["config"] == cfg} if os.path.exists(out) else set()
    g255 = X[te_a, cols.index("MAX_TTL")] == 255
    print(cfg, "| fit", len(fit), "sources", len(src), "copies", n, "| test carriers", len(te_a), "of which MAX_TTL 255:", int(g255.sum()), flush=True)
    def run(draw, k, pick):
        t0 = time.time(); A, t = X[fit], att[fit].astype(np.int8)
        if pick is not None: A, t = np.concatenate([A, (X if k == "none" else E)[pick]]), np.concatenate([t, np.zeros(len(pick), np.int8)])
        Z, st = prep(A, LIN); m = RF(seed).fit(Z, t); s = lambda Q: m.score(prep(Q, LIN, st)[0])
        vb = s(X[val[~att[val]]]); sb = s(X[te_b]); strict = float(np.quantile(vb, 0.99, method="higher"))
        sc = {"h0": s(E[te_a]), "hk": s(Ek[te_a]), "h0_plain": s(X[te_a]), "hk_plain": s(Xk[te_a])}
        rows = {}
        for thr in [strict] + GRID:
            rows[f"{thr:g}" if thr not in (strict,) or thr in GRID else "strict"] = dict(threshold=thr, val_fa=float((vb > thr).mean()), test_fa=float((sb > thr).mean()),
                **{f"acc_{v}": float((q <= thr).mean()) for v, q in sc.items()}, acc_h0_g255=float((sc["h0"][g255] <= thr).mean()), acc_hk_g255=float((sc["hk"][g255] <= thr).mean()))
        rows["strict"] = rows.get("strict") or rows[f"{strict:g}"]
        sd = st[1][TT]; mu = st[0][TT]; ntree = 0; thr_raw = []
        for est in m.m.estimators_:
            f, th = est.tree_.feature, est.tree_.threshold; hit = False
            for j, col in enumerate(TT):
                raw = th[f == col] * sd[j] + mu[j]; thr_raw += [round(float(v), 3) for v in raw if 250 < v < 256]
                hit |= bool(((raw > 253) & (raw < 255)).any())
            ntree += hit
        flip = None
        if k != "none":                                                # trees that vote attack for a 255-group trigger flow at hop k but not at hop 0
            Q0, Qk = prep(E[te_a][g255], LIN, st)[0], prep(Ek[te_a][g255], LIN, st)[0]
            per = np.array([(e.predict_proba(Qk)[:, 1] > 0) & ~(e.predict_proba(Q0)[:, 1] > 0) for e in m.m.estimators_])
            flip = dict(trees_flipping_any=int(per.any(1).sum()), flows_with_a_flip=float(per.any(0).mean()), median_flips_per_flow=float(np.median(per.sum(0))))
        return dict(config=cfg, seed=seed, draw=draw, poison=k, strict=strict, sweep=rows, trees_ttl_split_253_255=ntree, ttl_thresholds_250_256=sorted(set(thr_raw)), flip=flip, seconds=round(time.time() - t0, 1))
    todo = [(-1, "twin", None)] + [(d, k, np.random.default_rng([seed, 1] if d == 0 else [seed, 1, d]).choice(src, n, replace=n > len(src))) for d in draws for k in (ed, "none")]
    for d, k, pick in todo:
        if (seed, d, k) in done: continue
        r = run(d, k, pick); open(out + ".tmp", "w").write(json.dumps(r) + "\n"); open(out, "a").write(open(out + ".tmp").read()); os.remove(out + ".tmp")
        s = r["sweep"]["strict"]; print(f"seed {seed} draw {d} {k:5s} strict {r['strict']:.3g} acc h0 {s['acc_h0']:.3f} hk {s['acc_hk']:.3f} | trees 253-255 {r['trees_ttl_split_253_255']} | flip {r['flip']} | {r['seconds']} s", flush=True)
