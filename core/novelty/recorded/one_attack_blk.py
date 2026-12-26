"""First published TTL backdoor, start to finish, EXPLORATORY (seed 42). Train on January 22, test on February 18.
Poison: copies of training attack flows that carry the trigger, labeled benign (supply chain, as in arXiv 1909.07866). Four poison versions by four attack versions:
typed = the published table rule; p1 = trigger in packet 1, recorded again; p2 = trigger in packet 2, recorded again; none = no trigger in the copies (label noise alone).
All scores are on test attacks that the never-poisoned twin catches before any edit. Finished runs are kept. usage: one_attack.py DATA.npz OUT.jsonl SEED MODEL..."""
import json, os, sys, time, numpy as np

def prep(X, st=None, spread=False):
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, TTL] = X[:, TTL]                     # TTL stays linear, everything else on a log scale
    if spread: Z = np.column_stack([Z, X[:, TTL[1]] - X[:, TTL[0]]])              # max minus min TTL as its own input, like the stdev column of the published table
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st

class MLP:
    def __init__(s, seed, epochs=12): s.seed, s.epochs = seed, epochs
    def fit(s, Z, t, bs=4096):
        import torch; s.torch = torch; torch.manual_seed(s.seed); s.dev = "cuda" if torch.cuda.is_available() else "cpu"; L, d = [], Z.shape[1]
        for _ in range(5): L += [torch.nn.Linear(d, 512), torch.nn.ReLU(), torch.nn.Dropout(0.2)]; d = 512
        s.net = torch.nn.Sequential(*L, torch.nn.Linear(d, 1)).to(s.dev); A, B = torch.tensor(Z, device=s.dev), torch.tensor(t, dtype=torch.float32, device=s.dev)
        g = torch.Generator().manual_seed(s.seed); o = torch.optim.Adam(s.net.parameters(), 1e-3); lo = torch.nn.BCEWithLogitsLoss()
        for e in range(s.epochs):
            s.net.train()
            for i in torch.randperm(len(A), generator=g).split(bs): i = i.to(s.dev); o.zero_grad(); lo(s.net(A[i])[:, 0], B[i]).backward(); o.step()
        s.net.eval(); return s
    def score(s, Z):
        with s.torch.no_grad(): return np.concatenate([s.net(s.torch.tensor(Z[i:i + 65536], device=s.dev))[:, 0].float().cpu().numpy() for i in range(0, len(Z), 65536)])

class LGBM:
    def __init__(s, seed): s.seed = seed
    def fit(s, Z, t):
        import lightgbm as lgb; s.m = lgb.LGBMClassifier(n_estimators=200, num_leaves=63, learning_rate=0.1, random_state=s.seed, n_jobs=6, deterministic=True, force_row_wise=True, verbose=-1).fit(Z, t); return s
    def score(s, Z): return s.m.predict(Z, raw_score=True, num_threads=6)

class RF:
    def __init__(s, seed): s.seed = seed
    def fit(s, Z, t):
        from sklearn.ensemble import RandomForestClassifier; s.m = RandomForestClassifier(100, random_state=s.seed, n_jobs=6).fit(Z, t); return s
    def score(s, Z): return s.m.predict_proba(Z)[:, 1]

if __name__ == "__main__":
    z = np.load(sys.argv[1]); out, seed = sys.argv[2], int(sys.argv[3]); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]
    gf = "ttl" in z.files; NT = list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"]; TTL = [cols.index(c) for c in NT]; att = y != names.index("Benign"); pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]   # gf: table made by go-flows, the recorder of the published attack
    def version(ix, v):
        Q = X[ix].copy()
        if v in ("p1", "p2"): Q[:, TTL] = T[ix][:, :len(TTL)] if v == "p1" else T[ix][:, len(TTL):]
        if v == "typed" and gf:                                                     # the published code itself: min, mean, max and population stdev of the forward direction
            c = lambda f: cols.index(f"apply({f}(ipTTL),forward)"); m = np.round(Q[:, c("mean")]); n = np.where(m < 128, m + 1, m - 1); k = np.maximum(pk[ix], 1)
            Q[:, c("min")], Q[:, c("max")], Q[:, c("mean")], Q[:, c("stdev")] = np.minimum(m, n), np.maximum(m, n), m + (n - m) / k, np.sqrt(k - 1) / k
        elif v == "typed":                                                          # published rule: all packets carry the mean TTL, the first one differs by 1
            m = np.round(Q[:, TTL].mean(1)); n = np.where(m < 128, m + 1, m - 1); Q[:, TTL[0]], Q[:, TTL[1]] = np.minimum(m, n), np.maximum(m, n)
        return Q
    can = pk >= 2
    if "only_attacker" in z.files: can &= z["attacker_starts"]                      # CIC: only flows the attacker address starts can carry a recorded edit, so typed, p1 and p2 are scored on the same flows
    rng = np.random.default_rng(seed); tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]; blk = (z["time"][order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]   # copy of one_attack.py with the blocks5 split (D-CIC-SPLIT), nothing else changed
    te_a, te_b = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
    print("fit", len(fit), "attacks", int(att[fit].sum()), "| validation", len(val), "attacks", int(att[val].sum()), "| test attacks that can carry the trigger", len(te_a), "of", int(((day == 2) & att).sum()), "benign", len(te_b), flush=True)
    cfg = f"{os.path.basename(sys.argv[1])}|rows {len(X)}|cols {len(cols)}|freeze-v1|split blocks5"
    done = {(r["seed"], r["model"], r["poison"], r["rate"]) for r in map(json.loads, open(out)) if r.get("config") == cfg} if os.path.exists(out) else set()
    for M in sys.argv[4:]:
        base, ref = {}, {}
        for rate, kinds in ((0.0, ["twin", "second twin"]), (0.01, ["typed", "p1", "p2", "none"]), ("all", ["typed", "p1", "p2", "none"])):        # "all" = one copy of every attack flow that can carry the trigger, as the published code does
            for k in kinds:
                if (seed, M, k, rate) in done and k != "twin": continue
                t0 = time.time(); n = len(src) if rate == "all" else int(round(rate * len(fit))); A, t = X[fit], att[fit].astype(np.int8)
                if n:                                                               # the same flows are copied for every poison version
                    pick = src if rate == "all" else np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
                    A, t = np.concatenate([A, version(pick, k)]), np.concatenate([t, np.zeros(n, np.int8)])
                sp = M.endswith("spread"); Z, st = prep(A, spread=sp); m = {"mlp": MLP, "mlp-long": lambda q: MLP(q, 60), "mlp-spread": MLP, "lgbm": LGBM, "rf": RF}[M](seed + (1000 if k == "second twin" else 0)).fit(Z, t); s = lambda Q: m.score(prep(Q, st, sp)[0])
                sc = {v: s(version(te_a, v)) for v in ("plain", "typed", "p1", "p2")}; sb = s(X[te_b]); vb = s(X[val[~att[val]]]); half = 0.5 if M == "rf" else 0.0
                # two alarm rules, always both reported: "half" = probability 0.5 (the published paper's rule), "1pc" = 1 percent false alarms on clean validation traffic
                for rule, thr in (("half", half), ("1pc", float(np.quantile(vb, 0.99, method="higher")))):
                    got = {v: q > thr for v, q in sc.items()}; fa = float((sb > thr).mean())
                    if k == "twin": base[rule] = got["plain"].copy(); ref[rule] = (float(got["plain"].mean()), fa)
                    b = base[rule]; r = dict(seed=seed, model=M, poison=k, rate=rate, rule=rule, n_poison=n, threshold=thr, false_alarms=fa, extra_false_alarms=fa - ref[rule][1], recall=float(got["plain"].mean()),
                             recall_loss=ref[rule][0] - float(got["plain"].mean()), scored=int(b.sum()), accepted={v: float((~g[b]).mean()) if b.any() else None for v, g in got.items()}, accepted_all={v: float((~g).mean()) for v, g in got.items()}, config=cfg,
                             median_score={v: float(np.median(q)) for v, q in sc.items()} | {"benign": float(np.median(sb))}, seconds=round(time.time() - t0, 1))
                    r["per_class"] = {str(names[c]): dict(n=int((b & (y[te_a] == c)).sum()), recall=float(b[y[te_a] == c].mean()), **{v: float((~g[b & (y[te_a] == c)]).mean()) for v, g in got.items()}) for c in np.unique(y[te_a]) if (b & (y[te_a] == c)).any()}
                    if (seed, M, k, rate) not in done: open(out, "a").write(json.dumps(r) + "\n")
                    print(f"{M:5s}{k:12s}{rule:5s} false alarms {fa:.4f} recall {r['recall']:.4f} | accepted: " + " ".join(f"{v} {a:.4f}" for v, a in r["accepted"].items()) + f" | median score typed {r['median_score']['typed']:.2f} benign {r['median_score']['benign']:.2f} | {r['seconds']} s", flush=True)
