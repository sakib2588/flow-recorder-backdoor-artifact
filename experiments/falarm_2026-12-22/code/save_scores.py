"""T2: train the main random-forest cells again with the paper's own recipe and SAVE every score, so any threshold can be read later without training.
Recipe copied from compare_defenses / tree_sweep: fit = first 80 percent of day 1 (UNSW) or blocks5 (CIC), poison = rng([seed, 1]).choice(sources, 1 percent of fit),
log scale except LIN fields, standardized on the training rows, RF(100). usage: save_scores.py CELL SEED     (C4_ROOT set, OUTDIR optional)"""
import json, os, pathlib, sys, time
import numpy as np
R = pathlib.Path(os.environ["C4_ROOT"]); sys.path.insert(0, str(R / "novelty/recorded")); from one_attack import RF as RF0
CF = R / "results/recorded/confirm"; OUT = pathlib.Path(os.environ.get("OUTDIR", pathlib.Path(__file__).resolve().parents[1] / "out/scores"))
TREES = int(os.environ.get("TREES", "100"))


class RF(RF0):
    def __init__(s, seed, mf="sqrt"): s.seed, s.mf = seed, mf
    def fit(s, Z, t):
        from sklearn.ensemble import RandomForestClassifier; s.m = RandomForestClassifier(TREES, random_state=s.seed, n_jobs=6, max_features=s.mf).fit(Z, t); return s


SMOKE = os.environ.get("SMOKE") == "1"
# table, edits, hop tables (same rows), split, drop list, score only carriers that the edit changes
CELLS = {
    "unsw_goflows": ("dual_edits_goflows.npz", ["t1"], "goflows-ttl", "time", None, False),
    "unsw_nprobe73": ("r11/t2w2/edits_nprobe.npz", ["w1", "c2", "t2"], {"1": "wide_hop1/edits_nprobe.npz", "4": "wide_hop4/edits_nprobe.npz"}, "time", None, False),
    "unsw_nprobe73_pruned": ("r11/t2w2/edits_nprobe.npz", ["w1", "c2"], None, "time", "reach_pruned_drop.txt", False),
    "unsw_nprobe46": ("unsw_one_copy.npz", ["p1", "p2"], None, "time", None, False),
    "cic_nprobe46": ("cic_nprobe.npz", ["p1", "p2"], None, "blocks5", None, False),
    "unsw_inputs2": ("r11/t2w2/edits_nprobe.npz", ["t2", "w2"], None, "time", None, False),      # same table, only the inputs per split change
    "unsw_inputs8": ("r11/t2w2/edits_nprobe.npz", ["t2", "w2"], None, "time", None, False),
    "unsw_inputs16": ("r11/t2w2/edits_nprobe.npz", ["t2", "w2"], None, "time", None, False),
    "unsw_inputs33": ("r11/t2w2/edits_nprobe.npz", ["t2", "w2"], None, "time", None, False),
    "cic_goflows": ("cic_goflows_e.npz", ["p1"], "goflows-ttl", "blocks5", None, False),
    "cic_nprobe73": ("cic_wide_nprobe.npz", ["c2"], None, "blocks5", None, True),
    "cic_nprobe73_pruned": ("cic_wide_nprobe.npz", ["c2"], None, "blocks5", "reach_pruned_drop_cic.txt", True)}


def prep(X, LIN, st=None):
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, LIN] = X[:, LIN]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st


def split(day, tm, kind):
    tr = np.flatnonzero(day == 1); o = tr[np.argsort(tm[tr], kind="stable")]
    if kind == "time": c = int(0.8 * len(o)); return o[:c], o[c:]
    b = (tm[o] // 300000).astype(np.int64); u = np.unique(b); v = np.isin(b, u[4::5]); return o[~v], o[v]


def main(cell, seed):
    f, edits, hops, kind, drop, present = CELLS[cell]; z = np.load(CF / f); cols = [str(c) for c in z["cols"]]; X, y = z["X"], z["y"]
    att = y != [str(n) for n in z["names"]].index("Benign"); day = z["day"]
    if "T" in z.files:                                     # 46-field nProbe tables: T holds MIN_TTL, MAX_TTL recorded after the packet-1 edit, then after the packet-2 edit
        J = [cols.index("MIN_TTL"), cols.index("MAX_TTL")]; E = {}; car = X[:, cols.index("IN_PKTS")] >= 2
        for i, e in enumerate(edits): Q = X.copy(); Q[:, J] = z["T"][:, 2 * i:2 * i + 2]; E[e] = Q
        if "only_attacker" in z.files: car &= z["attacker_starts"]
    else: car, E = z["carrier"], {e: z[f"E_{e}"] for e in edits}
    keep = np.arange(len(cols))
    if drop:
        d = set((CF / drop).read_text().replace(",", " ").split()); keep = np.array([j for j, c in enumerate(cols) if c not in d]); assert len(keep) == len(cols) - len(d), (len(keep), len(d))
    LIN0 = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; LIN = [i for i, j in enumerate(keep) if j in set(LIN0)]
    fit, val = split(day, z["time"], kind); src = np.flatnonzero(att & car); src = src[np.isin(src, fit)]
    ta, tb = np.flatnonzero((day == 2) & att & car), np.flatnonzero((day == 2) & ~att); tall = np.flatnonzero((day == 2) & att)
    if present: ta = ta[(E[edits[0]][ta] != X[ta]).any(1)]
    if SMOKE: fit = fit[::12]; src = src[np.isin(src, fit)]; tb = tb[::12]; tall = tall[::12]
    n = int(round(0.01 * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
    T = {"plain": X[ta]} | {e: E[e][ta] for e in edits}
    if hops == "goflows-ttl":                              # a hop lowers every TTL of the attacker direction by one, the spread stays
        J = [cols.index(f"apply({g}(ipTTL),forward)") for g in ("min", "mean", "max")]
        for v in ("plain", edits[0]):
            for k in (1, 4): Q = T[v].copy(); Q[:, J] -= k; T[f"{v}@{k}"] = Q
    elif hops:
        for k, g in hops.items():
            q = np.load(CF / g); assert np.array_equal(q["y"], y) and [str(c) for c in q["cols"]] == cols; XK = q["X"]; assert np.array_equal(XK[fit[:200000]], X[fit[:200000]]); T[f"plain@{k}"] = XK[ta]; del XK
            for e in edits:
                if f"E_{e}" in q.files: T[f"{e}@{k}"] = q[f"E_{e}"][ta]
    for p in ["twin", "none"] + edits:
        o = OUT / (f"{cell}__{p}__{seed}.npz" if TREES == 100 else f"{cell}_trees{TREES}__{p}__{seed}.npz")
        if o.exists(): print("skip", o.name, flush=True); continue
        t0 = time.time(); A, t = X[fit][:, keep], att[fit].astype(np.int8)
        if p != "twin": A, t = np.concatenate([A, (X if p == "none" else E[p])[pick][:, keep]]), np.concatenate([t, np.zeros(n, np.int8)])
        Z, st = prep(A, LIN); m = RF(seed, int(cell[11:]) if cell.startswith("unsw_inputs") else "sqrt").fit(Z, t); s = lambda Q: m.score(prep(Q[:, keep], LIN, st)[0]).astype(np.float32)
        use = {v: q for v, q in T.items() if p in ("twin", "none") or v.split("@")[0] in ("plain", p)}
        S = {f"s_{v}": s(q) for v, q in use.items()}; S.update(val_benign=s(X[val[~att[val]]]), test_benign=s(X[tb]), test_attack=s(X[tall]))
        OUT.mkdir(parents=True, exist_ok=True); tmp = OUT / f".{o.name}.tmp"
        with open(tmp, "wb") as fh: np.savez_compressed(fh, inputs=len(keep), copies=0 if p == "twin" else n, **S)
        os.replace(tmp, o); thr = float(np.quantile(S["val_benign"], .99, method="higher"))
        print(f"{cell} {p} {seed} strict thr {thr:.4g} | " + " ".join(f"{k[2:]} {float((v <= thr).mean()):.3f}/{float((v <= .5).mean()):.3f}" for k, v in S.items() if k[:2] == "s_") + f" | {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__": main(sys.argv[1], int(sys.argv[2]))
