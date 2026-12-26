"""Raw-feature positive control, as run (A) vs truly loud linear sentinel (B), for the forest defense runs. No model is trained.
args: worktree table edits split seed out.jsonl. Detectors and prep are compare_defenses.py functions, unchanged."""
import os, sys, json, pathlib
W = pathlib.Path(sys.argv[1]); os.chdir(W); sys.path[:0] = [str(W / "novelty/recorded"), str(W)]
import numpy as np, compare_defenses as C
from sklearn.metrics import roc_auc_score
tab, edits, split, seed, out = W / sys.argv[2], sys.argv[3].split(","), sys.argv[4], int(sys.argv[5]), sys.argv[6]
z = np.load(tab); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"]); day, tm, carrier = z["day"], z["time"], z["carrier"]
E = {e: z[f"E_{e}"] for e in edits}; att = y != names.index("Benign")
LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit = order[:cut]
if split == "blocks5":
    blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit = order[~vb]
src = fit[(att & carrier)[fit]]; changed = np.any([(E[e] != X).any(0) for e in edits], axis=0)
n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
lab_p = np.concatenate([att[fit].astype(np.int8), np.zeros(n, np.int8)]); tgt = np.flatnonzero(lab_p == 0); is_copy = tgt >= len(fit)
ben = X[fit][~att[fit]]
sA = int(np.flatnonzero(~changed)[0]); vA = 1000.0 * (abs(float(ben[:, sA].max())) + 1.0)
linB = [j for j in LIN if not changed[j] and ben[:, j].std() > 0]
V = [("A_as_run", sA, vA)] + ([("B_linear_50sd", linB[0], float(ben[:, linB[0]].max() + 50 * ben[:, linB[0]].std()))] if linB else [])
for tag, s, v in V:
    Vl = X[pick].copy(); Vl[:, s] = v; Ze, _ = C.prep(np.concatenate([X[fit], Vl]), LIN); Zt = Ze[tgt]
    res = {}
    for name, sc in (("isolation forest", C.isolation_scores(Zt, seed)), ("spectral raw", C.spectral_scores(Zt, 1)), ("spectre raw", C.spectre_scores(Zt))):
        f = C.top_flags(sc, n); res[name] = dict(recall=round(float(f[is_copy].mean()), 4), auc=round(float(roc_auc_score(is_copy, sc)), 4))
    d = dict(table=tab.name, seed=seed, variant=tag, sentinel=cols[s], linear=s in LIN, z_copy=round(float(Ze[len(fit):, s].mean()), 2),
             z_benign_max=round(float(Ze[:len(fit)][~att[fit], s].max()), 2), detectors=res)
    print(json.dumps(d), flush=True); open(out, "a").write(json.dumps(d) + "\n")
if not linB: print(json.dumps(dict(table=tab.name, note="no unedited linear column with variance")), flush=True)
