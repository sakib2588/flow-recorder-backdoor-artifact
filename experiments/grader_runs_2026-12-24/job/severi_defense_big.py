"""COPY of severi_defense.py, December 24, 2026: the surrogate is the detector itself, 100 trees on all rows. Nothing else changed.
Round 9 (2026-12-22): the model-agnostic cluster defense of Severi et al. (MILCOM 2025; arXiv 2407.08159v4, Section 4 and
Algorithm 1), re-implemented from the paper's description (no outside code), on the bcr_defense.py harness: same data, split, prep,
poison draw, twin and label-noise references, gate, loud control and endpoint.

Severi et al.: (1) rank features with an entropy decision tree and keep the top |F| (4 for network traffic); (2) cluster the
benign-labeled training rows with OPTICS in those features; (3) start the clean set from the largest cluster plus every
malicious-labeled row, train a surrogate, score each remaining cluster by its mean log-loss, move the lowest-loss window (5 percent of
the clusters) into the clean set and repeat; (4) stop at 80 percent of the clusters and discard the rest (fixed-threshold filtering).
Deviations, disclosed: OPTICS (min_samples 10) runs on a random sample of 30,000 benign-labeled rows of the model's standardized
inputs, and every other row takes the cluster of its nearest sampled clustered row; the surrogate is a random forest of 30 trees each
on 20 percent of the rows; the z-score and patching variants are not run. The final model is retrained without the discarded rows.
usage (env as compare_defenses.py: TABLE, EDITS, SPLIT, PRESENT, OUT): severi_defense.py SEED [SEED ...]   random forest only.
Checkpoint: one block of JSON lines per seed in OUT; a finished seed is skipped."""
import json, os, pathlib, sys, time
import numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
os.environ.setdefault("OUT", str(HERE.parents[1] / "results/recorded/confirm/r9/severi_unsw.jsonl"))
import compare_defenses as C                                         # importing runs only its config block, not main()

M, NFEAT, NSAMPLE, MINS, WIN, STOP = "rf", 4, int(os.environ.get("SEV_SAMPLE", "30000")), 10, 0.05, 0.80


def severi_flags(Z, lab, seed):
    """Return a bool mask over the benign-labeled rows (lab == 0): True = discarded by the defense, plus a short info dict."""
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.cluster import OPTICS
    from sklearn.neighbors import NearestNeighbors
    from sklearn.ensemble import RandomForestClassifier
    F = np.argsort(DecisionTreeClassifier(criterion="entropy", random_state=seed).fit(Z, lab).feature_importances_)[::-1][:NFEAT]
    ben, mal = np.flatnonzero(lab == 0), np.flatnonzero(lab == 1); ZF = np.ascontiguousarray(Z[:, F])
    smp = np.sort(np.random.default_rng([seed, 11]).choice(ben, min(NSAMPLE, len(ben)), replace=False))
    ls = OPTICS(min_samples=MINS, n_jobs=6).fit(ZF[smp]).labels_; ok = ls >= 0
    if not ok.any(): ls, ok = np.zeros(len(smp), int), np.ones(len(smp), bool)
    _, idx = NearestNeighbors(n_neighbors=1).fit(ZF[smp[ok]]).kneighbors(ZF[ben]); cl = ls[ok][idx[:, 0]]
    ids, sizes = np.unique(cl, return_counts=True); members = {c: ben[cl == c] for c in ids}
    clean = {int(ids[np.argmax(sizes)])}; rest = set(int(c) for c in ids) - clean
    win, target, rounds = max(1, int(round(WIN * len(ids)))), int(np.ceil(STOP * len(ids))), 0
    while len(clean) < target and rest:
        rows = np.concatenate([members[c] for c in clean] + [mal])
        f = RandomForestClassifier(n_estimators=100, n_jobs=6, random_state=seed).fit(Z[rows], lab[rows])
        rl = sorted(rest); allr = np.concatenate([members[c] for c in rl]); lens = np.array([len(members[c]) for c in rl])
        p0 = f.predict_proba(Z[allr])[:, list(f.classes_).index(0)]
        loss = np.bincount(np.repeat(np.arange(len(rl)), lens), -np.log(np.clip(p0, 1e-6, 1.0))) / lens
        add = {rl[i] for i in np.argsort(loss, kind="stable")[:win]}; clean |= add; rest -= add; rounds += 1
    drop = np.isin(cl, sorted(rest)) if rest else np.zeros(len(ben), bool)
    return drop, dict(features=[int(j) for j in F], clusters=int(len(ids)), sampled_noise=int((~ok).sum()), rounds=rounds, discarded_clusters=len(rest))


def main():
    seeds = [int(s) for s in sys.argv[1:]]; OUT = pathlib.Path(os.environ["OUT"])
    z = np.load(C.TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"])
    day, tm, carrier = z["day"], z["time"], z["carrier"]; E = {e: z[f"E_{e}"] for e in C.EDITS}
    att = y != names.index("Benign")
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    if C.SPLIT == "blocks5":
        blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    if C.SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
    src = fit[(att & carrier)[fit]]
    te_a = np.flatnonzero((day == 2) & att & carrier); te_b = np.flatnonzero((day == 2) & ~att)
    if C.PRESENT: te_a = te_a[np.any([(E[e][te_a] != X[te_a]).any(1) for e in C.EDITS], axis=0)]
    if C.SMOKE: te_b = te_b[::10]
    valb = val[~att[val]]
    changed = np.any([(E[e] != X).any(0) for e in C.EDITS], axis=0); sentinel = int(np.flatnonzero(~changed)[0])
    sentinel_value = 1000.0 * (abs(float(X[fit][~att[fit], sentinel].max())) + 1.0)
    cfg = f"{C.TABLE.name}|fit{len(fit)}|rate{C.RATE}|sentinel {cols[sentinel]}={sentinel_value:.1f}|severi f{NFEAT} sample{NSAMPLE} min{MINS} win{WIN} stop{STOP} surrogate100full|smoke{C.SMOKE}|v1" + (f"|split {C.SPLIT}" if C.SPLIT else "") + ("|trigger-present" if C.PRESENT else "")
    print("config", cfg, "| fit", len(fit), "| sources", len(src), flush=True)
    T = ({"plain": X[te_a], **{e: E[e][te_a] for e in C.EDITS}}, X[te_b], X[valb])
    done = {r["seed"] for r in map(json.loads, open(OUT)) if r.get("config") == cfg and r.get("kind") == "seed-done"} if OUT.exists() else set()
    lab_fit = att[fit].astype(np.int8)
    for seed in seeds:
        if seed in done: print("skip", seed, flush=True); continue
        t0 = time.time(); rows = []; base = dict(seed=seed, model=M, config=cfg, detector="cluster defense (Severi et al. 2025)")
        n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
        V = {**{e: E[e][pick] for e in C.EDITS}, "loud": X[pick].copy()}; V["loud"][:, sentinel] = sentinel_value
        lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)]); tgt = np.flatnonzero(lab_p == 0); is_copy = tgt >= len(fit)
        T0 = C.fit_eval(M, X[fit], lab_fit, LIN, seed, T); NONE = C.fit_eval(M, np.concatenate([X[fit], X[pick]]), lab_p, LIN, seed, T)
        ctl = None
        for e in ("loud",) + C.EDITS:
            Ae = np.concatenate([X[fit], V[e]]); Ze, st = C.prep(Ae, LIN); und = None
            if e != "loud": m = C.train(M, Ze, lab_p, seed); und = C.evaluate(m, st, LIN, T, M); del m
            drop, info = severi_flags(Ze, lab_p, seed); del Ze
            flags = drop; rec = float(flags[is_copy].mean()); fpr = float(flags[~is_copy].mean())
            print(f"[{seed}] {e}: {info} | flagged copy recall {rec:.4f} benign rows flagged {fpr:.5f} | {time.time() - t0:.0f} s", flush=True)
            if e == "loud":
                ctl = rec; rows.append(dict(base, kind="control", edit="loud", recall=rec, fpr=fpr, info=info, passed=bool(rec >= C.CONTROL_MIN))); continue
            rows.append(dict(base, kind="detect", edit=e, recall=rec, fpr=fpr, info=info))
            keep = np.ones(len(Ae), bool); keep[tgt[flags]] = False      # mitigation as in Severi et al.: discard the suspect clusters, retrain
            ev = C.fit_eval(M, Ae[keep], lab_p[keep], LIN, seed, T)
            for rule in ("half", "1pc"):
                fa_c = ev[rule]["fa"] - T0[rule]["fa"]; loss = T0[rule]["recall"] - ev[rule]["recall"]; twin = T0[rule]["recall"]
                b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
                rows.append(dict(base, kind="endpoint", edit=e, rule=rule, accepted=ev[rule]["acc"][e], added=ev[rule]["acc"][e] - b,
                                 undefended_added=und[rule]["acc"][e] - b, twin_recall=twin, extra_false_alarms=fa_c, recall_loss=loss,
                                 control_recall=ctl, gate=bool(twin >= C.TWIN_MIN and fa_c <= C.FA_MAX and loss <= C.LOSS_MAX)))
                print(f"[{seed}] {e} {rule}: undefended {rows[-1]['undefended_added']:+.4f} after Severi {rows[-1]['added']:+.4f} gate {rows[-1]['gate']}", flush=True)
        rows.append(dict(base, kind="seed-done", seconds=round(time.time() - t0)))
        OUT.parent.mkdir(parents=True, exist_ok=True); tmp = OUT.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with open(OUT, "a") as f: f.write(tmp.read_text())
        os.remove(tmp); print(f"seed {seed} done in {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    main()
