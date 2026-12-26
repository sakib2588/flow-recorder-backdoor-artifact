"""Price of each defense on training data WITHOUT poison. Rules: RULES.md. usage: clean_cost.py SEED   (env as compare_defenses.py: TABLE, EDITS, SPLIT, PRESENT, OUT, SMOKE)
Defense code is imported from compare_defenses.py, severi_defense.py, bcr_defense.py, bachl_prune.py, nothing is reimplemented.
One JSON line per arm is appended to OUT, a finished arm is skipped."""
import copy, json, os, pathlib, sys, time
import numpy as np
HERE = pathlib.Path(__file__).resolve().parent; TH = int(os.environ.get("OMP_NUM_THREADS", "2")); os.environ["LOKY_MAX_CPU_COUNT"] = str(TH)
sys.path[:0] = [str(HERE / "novelty/recorded"), str(HERE)]
try: import torch
except ImportError:                                                  # the forest arms use no torch; the imported files only need the names
    import types
    torch = types.ModuleType("torch"); torch.nn = types.ModuleType("torch.nn"); torch.nn.functional = types.ModuleType("torch.nn.functional"); torch.nn.Module = object; torch.Tensor = type("Tensor", (), {}); torch.stand_in = True
    torch.no_grad = lambda *a, **k: (lambda f: f); sys.modules.update({"torch": torch, "torch.nn": torch.nn, "torch.nn.functional": torch.nn.functional})
import one_attack
def _fit(s, Z, t):                                                   # same forest as one_attack.RF, only the number of threads differs
    from sklearn.ensemble import RandomForestClassifier; s.m = RandomForestClassifier(100, random_state=s.seed, n_jobs=TH).fit(Z, t); return s
one_attack.RF.fit = _fit
import compare_defenses as C, severi_defense as S, bcr_defense as B, bachl_prune as P
if hasattr(torch, "stand_in"): [sys.modules.pop(k) for k in ("torch", "torch.nn", "torch.nn.functional")]   # the stand-in must not be seen by scipy
M = "rf"; OUT = pathlib.Path(os.environ["OUT"]); seed = int(sys.argv[1])
z = np.load(C.TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"]); day, tm, carrier = z["day"], z["time"], z["carrier"]
att = y != names.index("Benign")
LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
if C.SPLIT == "blocks5":
    blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
elif C.SPLIT: raise SystemExit("unknown SPLIT")
if C.SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
src = fit[(att & carrier)[fit]]; te_a = z["te_a"]; te_b = np.flatnonzero((day == 2) & ~att); allatt = np.flatnonzero((day == 2) & att)
if C.SMOKE: te_b = te_b[::10]
valb = val[~att[val]]; vatt = val[att[val]]; pool = vatt if len(vatt) >= B.NDET else fit[att[fit] & ~np.isin(fit, src)]
T = ({"plain": X[te_a], "all": X[allatt], **{f"class {names[k]}": X[allatt[y[allatt] == k]] for k in np.unique(y[allatt])}}, X[te_b], X[valb])
Xf = X[fit]; lab = att[fit].astype(np.int8); n = int(round(C.RATE * len(fit))); tgt = np.flatnonzero(lab == 0)
cfg = f"{C.TABLE.name}|fit{len(fit)}|budget{n}|clean, no poison|smoke{C.SMOKE}|v1" + (f"|split {C.SPLIT}" if C.SPLIT else "") + ("|trigger-present" if C.PRESENT else "")
done = {r["arm"] for r in map(json.loads, open(OUT)) if r["config"] == cfg and r["seed"] == seed} if OUT.exists() else set()
ARMS = os.environ.get("ARMS"); done |= (set("undefended second random isolation spectral spectre bcr severi bachl".split()) - set(ARMS.split(","))) if ARMS else set()
import sklearn; print("sklearn", sklearn.__version__, "numpy", np.__version__, "threads", TH, flush=True)
print("config", cfg, "seed", seed, "| test carriers", len(te_a), "all attacks", len(allatt), "benign", len(te_b), "| done", sorted(done), flush=True)
def peak():
    try: import resource; return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e6, 2)
    except ImportError: return "?"
def write(arm, ev, t0, **info):
    r = dict(seed=seed, config=cfg, arm=arm, seconds=round(time.time() - t0), info=info)
    for rule in ("half", "1pc"): r[rule] = dict(recall_carriers=ev[rule]["recall"], recall_all=1 - ev[rule]["acc"]["all"], fa=ev[rule]["fa"], per_class={k[6:]: 1 - v for k, v in ev[rule]["acc"].items() if k.startswith("class ")})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "a") as f: f.write(json.dumps(r) + chr(10))
    print(f"[{seed}] {arm}: 1pc carriers {r['1pc']['recall_carriers']:.4f} all {r['1pc']['recall_all']:.4f} fa {r['1pc']['fa']:.4f} | half all {r['half']['recall_all']:.4f} fa {r['half']['fa']:.4f} | {info} | {r['seconds']} s | peak {peak()} GB", flush=True)
def retrain(flags, relabel=False):
    keep, l2 = np.ones(len(fit), bool), lab.copy()
    if relabel: l2[tgt[flags]] = 1
    else: keep[tgt[flags]] = False
    return C.fit_eval(M, Xf[keep], l2[keep], LIN, seed, T)
t0 = time.time(); Zf, st = C.prep(Xf, LIN); m = C.train(M, Zf, lab, seed)
if "undefended" not in done: write("undefended", C.evaluate(m, st, LIN, T, M), t0)
if "second" not in done: t0 = time.time(); write("second", C.fit_eval(M, Xf, lab, LIN, seed + 1, T), t0)
if "random" not in done:
    t0 = time.time(); f = np.zeros(len(tgt), bool); f[np.random.default_rng([seed, 21]).choice(len(tgt), n, replace=False)] = True; write("random", retrain(f), t0, flagged=int(f.sum()))
names3 = {"isolation": lambda Z: C.isolation_scores(Z, seed), "spectral": lambda Z: C.spectral_scores(Z, 1), "spectre": C.spectre_scores}
for arm, fn in names3.items():
    if arm in done: continue
    t0 = time.time(); f = C.top_flags(fn(Zf[tgt]), n); write(arm, retrain(f), t0, flagged=int(f.sum()))
if "bcr" not in done:
    t0 = time.time(); Dset = X[np.random.default_rng([seed, 7]).choice(pool, B.NDET, replace=False)].astype(np.float64)
    sc = B.bcr_scores(m, st, LIN, Xf[tgt].astype(np.float64), Dset); f, cv, tied, ti = B.top_flags_random_ties(sc, n, seed); write("bcr", retrain(f, True), t0, flagged=int(f.sum()), cutoff=float(cv), tied=tied)
if "severi" not in done:
    t0 = time.time(); f, info = S.severi_flags(Zf, lab, seed); write("severi", retrain(f), t0, flagged=int(f.sum()), **info)
if "bachl" not in done:
    t0 = time.time(); Zv = C.prep(X[val], LIN, st)[0]; yv = att[val]; use = int(yv.sum()) >= 100
    def vs(): p = m.m.predict_proba(Zv)[:, 1] > 0.5; return (float(p[yv].mean()) if use else 0.0), float(p[~yv].mean())
    r0, f0 = vs(); base = [P.prune_order(t, Zv) for t in m.m.estimators_]; pruned = [set() for _ in base]; pos = [0] * len(base); best = None
    for fr in P.FRACS:
        for i, t in enumerate(m.m.estimators_):
            o, par = base[i]; stop = int(round(fr * len(o)))
            while pos[i] < stop: P.prune_leaf(t, o[pos[i]], par, pruned[i]); pos[i] += 1
        vr, vf = vs()
        if (not use or r0 - vr <= C.LOSS_MAX) and vf - f0 <= C.FA_MAX: best = (fr, C.evaluate(m, st, LIN, T, M))
    if best is None: print("bachl: no fraction met the validation rule", flush=True)
    else: write("bachl", best[1], t0, chosen_frac=best[0], leaves=int(sum(len(o) for o, _ in base)))
print("SEED DONE", seed, flush=True)
