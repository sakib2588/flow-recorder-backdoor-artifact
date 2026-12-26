"""TTL trigger at lower doses on a stored table. Forest, scaling and splits are those of one_attack.py and one_attack_blk.py. Doses are nested: the first n flows of the stored 1 percent draw.
usage: dose.py TABLE.npz time|blocks5 OUT.jsonl SEED,SEED KIND,KIND DOSE,DOSE     (KIND p1 p2; clean twin and label noise are always trained; finished models are skipped)"""
import json, os, sys, time, numpy as np
import one_attack as oa

def main(table, split, out, seeds, kinds, doses):
    z = np.load(table); X, T, y, names, cols, day = z["X"], z["T"], z["y"], list(z["names"]), list(z["cols"]), z["day"]; gf = "ttl" in z.files
    TTL = oa.TTL = [cols.index(c) for c in (list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"])]; att = y != names.index("Benign"); can = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")] >= 2
    if "only_attacker" in z.files: can &= z["attacker_starts"]
    def version(ix, v):
        Q = X[ix].copy()
        if v in ("p1", "p2"): Q[:, TTL] = T[ix][:, :len(TTL)] if v == "p1" else T[ix][:, len(TTL):]
        return Q
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(z["time"][tr], kind="stable")]
    if split == "blocks5": b = (z["time"][order] // 300000).astype(np.int64); vb = np.isin(b, np.unique(b)[4::5]); fit, val = order[~vb], order[vb]
    else: assert split == "time"; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    te_a, te_b = np.flatnonzero((day == 2) & att & can), np.flatnonzero((day == 2) & ~att); src = np.flatnonzero(att & can); src = src[np.isin(src, fit)]; vben = val[~att[val]]
    cfg = f"{os.path.basename(table)}|rows {len(X)}|cols {len(cols)}|split {split}|nested"; print(cfg, "fit", len(fit), "training attacks", int(att[fit].sum()), "eligible", len(src), "test attacks", len(te_a), flush=True)
    done = {(r["seed"], r["poison"], r["rate"]) for r in map(json.loads, open(out))} if os.path.exists(out) else set()
    for seed in seeds:
        n1 = int(round(0.01 * len(fit))); full = np.random.default_rng([seed, 1]).choice(src, n1, replace=n1 > len(src))     # the draw of one_attack.py
        for rate, k in [(0.0, "twin")] + [(d, k) for d in doses for k in (*kinds, "none")]:
            if (seed, k, rate) in done: continue
            t0 = time.time(); n = int(round(rate * len(fit))); pick = full[:n]; C = version(pick, k); A, t = X[fit], att[fit].astype(np.int8)
            if n: A, t = np.concatenate([A, C]), np.concatenate([t, np.zeros(n, np.int8)])
            Z, st = oa.prep(A); m = oa.RF(seed).fit(Z, t); s = lambda Q: m.score(oa.prep(Q, st)[0]); sc = {v: s(version(te_a, v)) for v in ("plain", "p1", "p2")}; sb, vb = s(X[te_b]), s(X[vben])
            for rounded in (False, True):
                g = (lambda q: np.round(q, 12)) if rounded else (lambda q: q)
                for rule, thr in (("half", 0.5), ("1pc", float(np.quantile(g(vb), 0.99, method="higher")))):
                    r = dict(seed=seed, model="rf", poison=k, rate=rate, rule=rule, rounded=rounded, threshold=thr, on_limit=int((g(vb) == thr).sum()), validation=int(len(vb)), n_poison=n, distinct=int(len(np.unique(C, axis=0))) if n else 0, eligible=int(len(src)), recall=float((g(sc["plain"]) > thr).mean()),
                             false_alarms=float((g(sb) > thr).mean()), accepted_all={v: float((g(q) <= thr).mean()) for v, q in sc.items()}, median_score={v: float(np.median(q)) for v, q in sc.items()}, near_half={v: int((np.abs(q - 0.5) < 1e-9).sum()) for v, q in sc.items()}, config=cfg, seconds=round(time.time() - t0, 1))
                    with open(out, "a") as f: f.write(json.dumps(r) + "\n")
            print(f"seed {seed} {k:4s} dose {rate} copies {n} strict: " + " ".join(f"{v} {(q <= thr).mean():.4f}" for v, q in sc.items()), f"| {time.time() - t0:.0f} s", flush=True)

if __name__ == "__main__": a = sys.argv; main(a[1], a[2], a[3], [int(x) for x in a[4].split(",")], a[5].split(","), [float(x) for x in a[6].split(",")])
