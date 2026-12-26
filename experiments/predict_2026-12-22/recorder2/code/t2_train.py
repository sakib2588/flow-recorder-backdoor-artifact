"""R13 copy of edit_attack_pred.py (R11): edited arrays hold the carrier rows only, see class Rows. DROP_COLS and PAD are not supported here.
A copy of edit_attack.py. Sampling seeds, preparation, models, alarm rules and scoring are unchanged. The only changes:
1. env RATES (default "0.01"): comma list of poison rates, numbers or "all". The 0.0 twins always run.
2. env POISON (default every E_ key): comma list of versions to poison with. "none", twin and second twin always run; scoring still covers every E_ key.
3. env N_JOBS (default 6): thread count of the random forest.
4. env MAX_FEATURES (default unset, sklearn's sqrt): integer max_features of the random forest only; part of the resume key when set.
5. the resume key holds the first 8 hex of the table's md5.
6. one_attack.py is imported from its own folder (env ARGUS_W), and no byte code is written there.
7. env PAD (default 0): appends PAD meaningless inputs pad_0.., each a copy of one input, rows permuted inside each day (np.random.default_rng([777, i])), that no edit
   in the file changes, cycling through those. X and every E_ array get the same values, so an edit never moves one. A pad column keeps its source's
   scale (linear or log). With MAX_FEATURES unset, max_features stays int(sqrt(unpadded input count)). PAD is part of the resume key when above 0.
usage: edit_attack_pred.py DATA.npz OUT.jsonl SEED MODEL..."""
import hashlib, json, os, pathlib, sys, time, numpy as np
sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("ARGUS_W", "core/novelty/recorded"))
from one_attack import MLP, LGBM, RF


def pad(X, E, n, day):
    """Appends n permuted copies of never-edited columns to X and, one array at a time, to every entry of E (changed in place).
    Returns the wider X and the source column of each added one."""
    p = X.shape[1]; still = [j for j in range(p) if all(np.array_equal(e[:, j], X[:, j]) for e in E.values())]; assert still, "every column is changed by some edit"
    src = [still[i % len(still)] for i in range(n)]; P = np.empty((len(X), n), np.float32)
    for i, j in enumerate(src):
        g = np.random.default_rng([777, i])                                           # shuffled inside each day, so no test-day value reaches a training row
        for d in np.unique(day): w = np.flatnonzero(day == d); P[w, i] = X[w[g.permutation(len(w))], j]
    def wider(A):
        B = np.empty((len(A), p + n), np.float32); B[:, :p] = A; B[:, p:] = P; return B
    for v in E: E[v] = wider(E[v])
    return wider(X), src


class Rows:
    """Edited rows kept for the carriers only, addressed by table row number. Any other row number is an error."""
    def __init__(s, rows, values, n): s.at = np.full(n, -1, np.int64); s.at[rows] = np.arange(len(rows)); s.v = values
    def __getitem__(s, ix): k = s.at[ix]; assert (k >= 0).all(), "edited version of a row that is no carrier"; return s.v[k]


MAXF = None                                                                         # set by main when padding


class Forest(RF):
    def fit(s, Z, t):
        from sklearn.ensemble import RandomForestClassifier
        k = int(os.environ["MAX_FEATURES"]) if os.environ.get("MAX_FEATURES") else MAXF; extra = {"max_features": k} if k else {}
        s.m = RandomForestClassifier(100, random_state=s.seed, n_jobs=int(os.environ.get("N_JOBS", "6")), **extra).fit(Z, t); return s


def prep(X, st=None):
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, LIN] = X[:, LIN]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st


if __name__ == "__main__":
    z = np.load(sys.argv[1]); out, seed = sys.argv[2], int(sys.argv[3]); X, y, names, cols, day = z["X"], z["y"], list(z["names"]), list(z["cols"]), z["day"]
    with open(sys.argv[1], "rb") as f: md5 = hashlib.file_digest(f, "md5").hexdigest()[:8]
    EDITS = tuple(k[2:] for k in z.files if k.startswith("E_")); E = {v: Rows(z["carrier_rows"], z[f"E_{v}"], len(X)) for v in EDITS}
    POISON = tuple(v for v in os.environ.get("POISON", ",".join(EDITS)).split(",") if v); assert set(POISON) <= set(EDITS), (POISON, EDITS)
    RATES = [v if v == "all" else float(v) for v in os.environ.get("RATES", "0.01").split(",")]
    drop = [c for c in os.environ.get("DROP_COLS", "").split(",") if c]                # ablation: these columns are never shown to the model
    assert not drop and not os.environ.get("PAD"), "not supported with carrier-only arrays"
    if drop:
        assert all(c in cols for c in drop), drop; keep = [j for j, c in enumerate(cols) if c not in drop]; X = X[:, keep]; E = {v: e[:, keep] for v, e in E.items()}; cols = [cols[j] for j in keep]; print("dropped", drop, flush=True)
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; att = y != names.index("Benign"); can = z["carrier"]
    PAD = int(os.environ.get("PAD") or 0)
    if PAD:
        p = X.shape[1]; MAXF = max(1, int(np.sqrt(p))); X, source = pad(X, E, PAD, day); cols = cols + [f"pad_{i}" for i in range(PAD)]
        LIN += [p + i for i, j in enumerate(source) if j in LIN]
    print("linear columns", [str(cols[j]) for j in LIN], flush=True)
    def version(ix, v): return X[ix].copy() if v in ("plain", "none") else E[v][ix].copy()
    tr = np.flatnonzero(day == 1)
    if os.environ.get("BUFFER") == "attack":                                          # leave out training ATTACK rows in a 5-minute block next to a test block (CIC block split); benign kept
        blk = (z["time"] // 300000).astype(np.int64); te_blocks = np.unique(blk[day == 2]); tr_blocks = np.unique(blk[day == 1])
        assert not np.intersect1d(te_blocks, tr_blocks).size, "a block holds rows of both days: the split is not block-wise"
        near = np.isin(blk[tr], np.concatenate([te_blocks - 1, te_blocks + 1])) & att[tr]; print("buffer: training attack rows left out next to a test block", int(near.sum()), "of", len(tr), flush=True); tr = tr[~near]
    if os.environ.get("DROP_FIT_MAXTTL"):                                           # causal test: training rows whose MAX_TTL is one of these values are left out (test rows untouched)
        bad = [float(v) for v in os.environ["DROP_FIT_MAXTTL"].split(",")]; m = np.isin(X[tr, cols.index("MAX_TTL")], bad); print("left out of training, MAX_TTL in", bad, int(m.sum()), "rows", flush=True); tr = tr[~m]
    if os.environ.get("PLANT_MAXTTL"):                                              # sufficiency test: VALUE:N sets MIN_TTL and MAX_TTL of N training attack non-carrier rows to VALUE (fixed draw, test rows untouched)
        val_, n_ = os.environ["PLANT_MAXTTL"].split(":"); pool = tr[att[tr] & ~can[tr]]; pl = np.random.default_rng(253).choice(pool, int(n_), replace=False)
        X = X.copy(); X[np.ix_(pl, [cols.index("MIN_TTL"), cols.index("MAX_TTL")])] = float(val_); print("planted MIN_TTL=MAX_TTL", val_, "on", len(pl), "training attack non-carrier rows of", len(pool), flush=True)
    order = tr[np.argsort(z["time"][tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    SPLIT = os.environ.get("SPLIT", "")
    if SPLIT == "blocks5":                                                            # validation = every fifth 5-minute block of day 1, so every class can reach fit
        blk = (z["time"][order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    elif SPLIT: raise SystemExit(f"unknown SPLIT {SPLIT}")
    te_a, te_b = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]
    changed = {v: float((E[v][te_a] != X[te_a]).any(1).mean()) if len(te_a) else None for v in EDITS}
    print("fit", len(fit), "attacks", int(att[fit].sum()), "| validation", len(val), "| poison sources", len(src), "| test attacks that can carry the edit", len(te_a), "of", int(((day == 2) & att).sum()), "benign", len(te_b), "| test rows changed by the edit", changed, flush=True)
    cfg = f"{os.path.basename(sys.argv[1])}|rows {len(X)}|cols {len(cols)}|drop {','.join(drop)}|freeze-v1" + (f"|split {SPLIT}" if SPLIT else "") + (f"|dropfit {os.environ['DROP_FIT_MAXTTL']}" if os.environ.get("DROP_FIT_MAXTTL") else "") + ("|buffer-attack" if os.environ.get("BUFFER") == "attack" else "") + (f"|plant {os.environ['PLANT_MAXTTL']}" if os.environ.get("PLANT_MAXTTL") else "") + (f"|maxf {os.environ['MAX_FEATURES']}" if os.environ.get("MAX_FEATURES") else "") + (f"|pad {PAD}" if PAD else "") + f"|md5 {md5}"          # resume key: a unit is reused only under the same table and columns
    done = {(r["seed"], r["model"], r["poison"], r["rate"]) for r in map(json.loads, open(out)) if r.get("config") == cfg} if os.path.exists(out) else set()
    chg = {v: (E[v][te_a] != X[te_a]).any(1) for v in EDITS}
    for M in sys.argv[4:]:
        base, ref = {}, {}
        for rate, kinds in [(0.0, ["twin", "second twin"])] + [(r, [*POISON, "none"]) for r in RATES]:
            for k in kinds:
                if (seed, M, k, rate) in done and k != "twin": continue
                t0 = time.time(); n = len(src) if rate == "all" else int(round(rate * len(fit))); A, t = X[fit], att[fit].astype(np.int8)
                if n:
                    pick = src if rate == "all" else np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
                    A, t = np.concatenate([A, version(pick, k)]), np.concatenate([t, np.zeros(n, np.int8)])
                Z, st = prep(A); m = {"mlp": MLP, "lgbm": LGBM, "rf": Forest}[M](seed + (1000 if k == "second twin" else 0)).fit(Z, t); s = lambda Q: m.score(prep(Q, st)[0])
                sc = {v: s(version(te_a, v)) for v in ("plain",) + EDITS}; sb = s(X[te_b]); vb = s(X[val[~att[val]]]); half = 0.5 if M == "rf" else 0.0
                for rule, thr in (("half", half), ("1pc", float(np.quantile(vb, 0.99, method="higher")))):
                    got = {v: q > thr for v, q in sc.items()}; fa = float((sb > thr).mean())
                    if k == "twin": base[rule] = got["plain"].copy(); ref[rule] = (float(got["plain"].mean()), fa)
                    b = base[rule]; r = dict(seed=seed, model=M, poison=k, rate=rate, rule=rule, n_poison=n, threshold=thr, false_alarms=fa, extra_false_alarms=fa - ref[rule][1], recall=float(got["plain"].mean()),
                             recall_loss=ref[rule][0] - float(got["plain"].mean()), scored=int(b.sum()), test_rows_changed=changed, accepted={v: float((~g[b]).mean()) if b.any() else None for v, g in got.items()},
                             accepted_all={v: float((~g).mean()) for v, g in got.items()},
                             accepted_changed={v: float((~g[chg[v]]).mean()) if v in chg and chg[v].any() else None for v, g in got.items()}, config=cfg,
                             median_score={v: float(np.median(q)) for v, q in sc.items()} | {"benign": float(np.median(sb))}, seconds=round(time.time() - t0, 1))
                    r["per_class"] = {str(names[c]): dict(n=int((b & (y[te_a] == c)).sum()), **{v: float((~g[b & (y[te_a] == c)]).mean()) for v, g in got.items()}) for c in np.unique(y[te_a]) if (b & (y[te_a] == c)).any()}
                    if (seed, M, k, rate) not in done: open(out, "a").write(json.dumps(r) + "\n")
                    print(f"{M:5s}{k:12s}{str(rate):5s}{rule:5s} false alarms {fa:.4f} recall {r['recall']:.4f} | accepted: " + " ".join(f"{v} {a:.4f}" for v, a in r["accepted"].items() if a is not None) + f" | {r['seconds']} s", flush=True)
