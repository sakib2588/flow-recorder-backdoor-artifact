"""Diagnostic (2026-12-21): is the failed positive control of the perceptron cell a property of the detectors, or of our control?
Seed 5521, CIC go-flows p1 table, default day split, MLP; reuses compare_defenses.py functions unchanged.
Variant A = the control as run (sentinel flowDurationMilliseconds = 1000 x benign max, then signed log in prep).
Variant B = a truly loud control: an unedited LINEAR column (not logged) set to benign max + 50 benign std.
Reports: loud implant (share of loud test attacks accepted at 1pc vs plain), sentinel z-score after prep, per-detector recall/AUC on copies,
and dead last-layer neurons of the p1-poisoned model."""
import os, sys, json, pathlib, time
W = pathlib.Path(sys.argv[1]); os.chdir(W); sys.path[:0] = [str(W / "novelty/recorded"), str(W)]
os.environ.update(TABLE=str(W / "results/recorded/confirm/cic_goflows_e.npz"), EDITS="p1", MODELS="mlp")
import numpy as np, torch
import compare_defenses as C
from sklearn.metrics import roc_auc_score
seed = int(os.environ.get("DSEED", "5521")); out = open(sys.argv[2], "a")
z = np.load(C.TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"]); day, tm, carrier = z["day"], z["time"], z["carrier"]
E = {"p1": z["E_p1"]}; att = y != names.index("Benign")
LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
src = fit[(att & carrier)[fit]]; te_a = np.flatnonzero((day == 2) & att & carrier); te_b = np.flatnonzero((day == 2) & ~att); valb = val[~att[val]]
changed = (E["p1"] != X).any(0)
n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
lab_fit = att[fit].astype(np.int8); lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)]); tgt = np.flatnonzero(lab_p == 0); is_copy = tgt >= len(fit)
ben = X[fit][~att[fit]]
sA = int(np.flatnonzero(~changed)[0]); vA = 1000.0 * (abs(float(ben[:, sA].max())) + 1.0)
linB = [j for j in LIN if not changed[j] and ben[:, j].std() > 0]; sB = linB[0]; vB = float(ben[:, sB].max() + 50 * ben[:, sB].std())
def log(d): d.update(seed=seed); print(json.dumps(d), flush=True); out.write(json.dumps(d) + "\n"); out.flush()
log(dict(step="setup", fit=len(fit), copies=n, sentinelA=cols[sA], valueA=vA, sentinelA_linear=sA in LIN, sentinelB=cols[sB], valueB=vB, linear_unedited=[cols[j] for j in linB]))
for tag, s, v in [x for x in (("A_as_run", sA, vA), ("B_linear_50sd", sB, vB)) if x[0][0] in os.environ.get("VARIANTS", "AB")]:
    t0 = time.time(); Vl = X[pick].copy(); Vl[:, s] = v
    Ze, st = C.prep(np.concatenate([X[fit], Vl]), LIN); m = C.train("mlp", Ze, lab_p, seed)
    zc = Ze[len(fit):, s]; zb = Ze[:len(fit)][~att[fit], s]
    sc = lambda Q: m.score(C.prep(Q, LIN, st)[0]); thr = float(np.quantile(sc(X[valb]), 0.99, method="higher"))
    Tl = X[te_a].copy(); Tl[:, s] = v
    acc_loud = float((sc(Tl) <= thr).mean()); acc_plain = float((sc(X[te_a]) <= thr).mean())
    dets, _ = C.detections("mlp", m, Ze[tgt], seed, n)
    res = {name: dict(recall=round(float(f[is_copy].mean()), 4), auc=(round(float(roc_auc_score(is_copy, sco)), 4) if sco is not None else None)) for name, app, sco, f in dets}
    A = C.acts(m, Ze[tgt]); dead = int((A.mean(0) == 0).sum())
    log(dict(step=tag, sentinel=cols[s], z_copy=round(float(zc.mean()), 2), z_benign_max=round(float(zb.max()), 2), loud_test_accepted_1pc=round(acc_loud, 4),
             plain_test_accepted_1pc=round(acc_plain, 4), detectors=res, dead_last_layer_neurons=dead, secs=round(time.time() - t0)))
    del Ze, m; torch.cuda.empty_cache()
if os.environ.get("NEURONS", "1") != "1": log(dict(step="DONE")); sys.exit(0)
# dead neurons of the p1-poisoned model (fine-pruning context)
Ze, st = C.prep(np.concatenate([X[fit], E["p1"][pick]]), LIN); m = C.train("mlp", Ze, lab_p, seed)
A = C.acts(m, C.prep(X[val], LIN, st)[0]); mu = A.mean(0)
log(dict(step="p1_model_neurons", dead=int((mu == 0).sum()), near_dead_lt_1e3=int((mu < 1e-3).sum()), width=int(A.shape[1])))
log(dict(step="DONE"))
