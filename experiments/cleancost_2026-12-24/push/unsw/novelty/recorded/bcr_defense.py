"""Round 8 (2026-12-21): the black-box benign-conversion-rate (BCR) detector of Ma et al. 2025 (IET Information Security,
doi 10.1049/ise2/6664900), re-implemented from the paper's description (no outside code), run beside the filters of
compare_defenses.py with the same data, split, prep, poison draw, twin and label-noise references, gate and loud control.

Ma et al.: a sample is superimposed (element-wise addition of feature vectors) on every clean malicious sample of a detection set,
and the benign conversion rate is the share of the sums the model classifies benign. A triggered sample turns many malicious samples
benign. Detected samples are relabeled malicious and the model is retrained.
Deviations, disclosed: (1) the detection set holds 50 clean attack rows of the validation part (the paper uses 2000), drawn with
rng([seed, 7]); (2) the paper's per-model BCR threshold is replaced by this study's fixed budget, flag as many benign-labeled training
rows as the poison holds, highest BCR first; (3) a sum counts as benign when the poisoned model scores it at or below the 0.5 cut;
(4) the sum is formed on the model's standardized inputs (BCR_SPACE=input, default; v1 added raw record values, which saturated every
rate at 1.000 in the smoke test because sums of raw TTLs and counts leave the training range).
usage (env as compare_defenses.py: TABLE, EDITS, SPLIT, PRESENT, OUT): bcr_defense.py SEED [SEED ...]   random forest only.
Checkpoint: one block of JSON lines per seed in OUT; a finished seed is skipped."""
import hashlib, json, os, pathlib, sys, time
import numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
os.environ.setdefault("OUT", str(HERE.parents[1] / "results/recorded/confirm/r8/bcr_unsw.jsonl"))
import compare_defenses as C                                         # importing runs only its config block, not main()

NDET, M = int(os.environ.get("NDET", "50")), "rf"           # round 8 fix plan E2: NDET=2000 matches the paper


SPACE = os.environ.get("BCR_SPACE", "input")                       # input: add the model's standardized input vectors (default); raw: add record values


def top_flags_random_ties(score, n, seed):
    """Flag the n highest scores, breaking ties at random with a fixed seed.
    v3 fix: compare_defenses.top_flags breaks ties by row position, and the poison copies sit at the end of
    the training rows, so a tie at the cutoff was resolved in favor of the copies (seed 8191 on CIC, 2026-12-22)."""
    key = np.random.default_rng([seed, 11]).random(len(score))
    order = np.lexsort((key, -score)); f = np.zeros(len(score), bool); f[order[:n]] = True
    cut = score[order[n - 1]]; tied = int((score == cut).sum()); tied_in = int((score[order[:n]] == cut).sum())
    return f, cut, tied, tied_in


def bcr_scores(m, st, LIN, A_raw, Dset, bs=200000, ckpt=None, every=100):
    """Share of the NDET sums a + d that the model scores at or below 0.5 (benign), formed in SPACE."""
    conv = np.zeros(len(A_raw), np.float64); Dz = C.prep(Dset, LIN, st)[0]
    # speed fix 2026-12-22: prep is row-wise with fixed st, so standardize A once instead of once per detection row
    # (the old loop spent most of its time in single-threaded numpy); results are bit-identical, tested before use
    Az = C.prep(A_raw, LIN, st)[0] if SPACE == "input" else None
    j0 = 0
    if ckpt is not None and ckpt.exists():                           # resume a long scoring pass (NDET=2000 takes hours)
        z = np.load(ckpt); conv[:] = z["conv"]; j0 = int(z["j"]); print(f"  resume scoring at detection row {j0} of {len(Dset)}", flush=True)
    for j, d in enumerate(Dset):
        if j < j0: continue
        if ckpt is not None and j > j0 and j % every == 0:
            tmp = ckpt.with_name(ckpt.stem + ".tmp.npz"); np.savez(tmp, conv=conv, j=j); os.replace(tmp, ckpt)
        for i in range(0, len(A_raw), bs):
            q = (Az[i:i + bs] + Dz[j]) if SPACE == "input" else C.prep(A_raw[i:i + bs] + d, LIN, st)[0]
            conv[i:i + bs] += m.score(q) <= 0.5
    return conv / len(Dset)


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
    valb = val[~att[val]]; vatt = val[att[val]]; pool = vatt if len(vatt) >= NDET else fit[att[fit] & ~np.isin(fit, src)]
    changed = np.any([(E[e] != X).any(0) for e in C.EDITS], axis=0); sentinel = int(np.flatnonzero(~changed)[0])
    sentinel_value = 1000.0 * (abs(float(X[fit][~att[fit], sentinel].max())) + 1.0)
    cfg = f"{C.TABLE.name}|fit{len(fit)}|rate{C.RATE}|sentinel {cols[sentinel]}={sentinel_value:.1f}|bcr ndet {NDET} space {SPACE}|smoke{C.SMOKE}|v3" + (f"|split {C.SPLIT}" if C.SPLIT else "") + ("|trigger-present" if C.PRESENT else "")
    print("config", cfg, "| fit", len(fit), "| sources", len(src), "| detection pool", len(pool), "from", "validation attacks" if pool is vatt else "fit attacks", flush=True)
    T = ({"plain": X[te_a], **{e: E[e][te_a] for e in C.EDITS}}, X[te_b], X[valb])
    done = {r["seed"] for r in map(json.loads, open(OUT)) if r.get("config") == cfg and r.get("kind") == "seed-done"} if OUT.exists() else set()
    lab_fit = att[fit].astype(np.int8)
    for seed in seeds:
        if seed in done: print("skip", seed, flush=True); continue
        t0 = time.time(); rows = []; base = dict(seed=seed, model=M, config=cfg, detector="BCR (Ma et al. 2025)")
        n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
        Dset = X[np.random.default_rng([seed, 7]).choice(pool, NDET, replace=False)].astype(np.float64)
        V = {**{e: E[e][pick] for e in C.EDITS}, "loud": X[pick].copy()}; V["loud"][:, sentinel] = sentinel_value
        lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)]); tgt = np.flatnonzero(lab_p == 0); is_copy = tgt >= len(fit)
        T0 = C.fit_eval(M, X[fit], lab_fit, LIN, seed, T); NONE = C.fit_eval(M, np.concatenate([X[fit], X[pick]]), lab_p, LIN, seed, T)
        ctl = None
        for e in ("loud",) + C.EDITS:
            Ae = np.concatenate([X[fit], V[e]]); Ze, st = C.prep(Ae, LIN); m = C.train(M, Ze, lab_p, seed); del Ze
            und = C.evaluate(m, st, LIN, T, M) if e != "loud" else None
            ck = OUT.parent / f"bcr_partial_{hashlib.md5(cfg.encode()).hexdigest()[:10]}_{seed}_{e}.npz" if NDET > 50 else None
            sc = bcr_scores(m, st, LIN, Ae[tgt].astype(np.float64), Dset, ckpt=ck); flags, cutv, tied, tied_in = top_flags_random_ties(sc, n, seed); print(f"[{seed}] {e}: cutoff rate {cutv:.3f}, rows tied at the cutoff {tied}, of which flagged {tied_in}", flush=True)
            rec = float(flags[is_copy].mean()); fpr = float(flags[~is_copy].mean())
            from sklearn.metrics import roc_auc_score
            auc = float(roc_auc_score(is_copy, sc)); n_ben_top = int((sc[~is_copy] >= sc[is_copy].max()).sum())
            print(f"[{seed}] {e}: AUC {auc:.4f} | benign rows at or above the highest copy rate {n_ben_top} (budget {n}) | copy rate q10/q50/q90 {np.quantile(sc[is_copy], [.1, .5, .9]).round(3).tolist()}", flush=True)
            print(f"[{seed}] {e}: BCR copies median {np.median(sc[is_copy]):.3f} benign median {np.median(sc[~is_copy]):.3f} | flagged copy recall {rec:.4f} fpr {fpr:.5f} | {time.time() - t0:.0f} s", flush=True)
            if e == "loud":
                ctl = rec; rows.append(dict(base, kind="control", edit="loud", recall=rec, fpr=fpr, auc=auc, cutoff=float(cutv), tied_at_cutoff=tied, tied_flagged=tied_in, passed=bool(rec >= C.CONTROL_MIN))); continue
            rows.append(dict(base, kind="detect", edit=e, recall=rec, fpr=fpr, auc=auc, cutoff=float(cutv), tied_at_cutoff=tied, tied_flagged=tied_in, benign_at_or_above_top_copy=n_ben_top, bcr_copy_median=float(np.median(sc[is_copy])), bcr_benign_median=float(np.median(sc[~is_copy]))))
            lab_r = lab_p.copy(); lab_r[tgt[flags]] = 1                # mitigation as in Ma et al.: relabel detected rows malicious, retrain
            ev = C.fit_eval(M, Ae, lab_r, LIN, seed, T)
            for rule in ("half", "1pc"):
                fa_c = ev[rule]["fa"] - T0[rule]["fa"]; loss = T0[rule]["recall"] - ev[rule]["recall"]; twin = T0[rule]["recall"]
                b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
                rows.append(dict(base, kind="endpoint", edit=e, rule=rule, accepted=ev[rule]["acc"][e], added=ev[rule]["acc"][e] - b,
                                 undefended_added=und[rule]["acc"][e] - b, twin_recall=twin, extra_false_alarms=fa_c, recall_loss=loss,
                                 control_recall=ctl, gate=bool(twin >= C.TWIN_MIN and fa_c <= C.FA_MAX and loss <= C.LOSS_MAX)))
                print(f"[{seed}] {e} {rule}: undefended {rows[-1]['undefended_added']:+.4f} after BCR {rows[-1]['added']:+.4f} gate {rows[-1]['gate']}", flush=True)
        rows.append(dict(base, kind="seed-done", seconds=round(time.time() - t0)))
        OUT.parent.mkdir(parents=True, exist_ok=True); tmp = OUT.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with open(OUT, "a") as f: f.write(tmp.read_text())
        os.remove(tmp); print(f"seed {seed} done in {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    main()
