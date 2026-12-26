"""H3 dose law (k / n^alpha) and H4 equivalence helpers, plus the shared plan / shard / resume logic.

All grids, triggers and pass rules are fixed in novelty/PREREG_2026-12-18.md (Section 0, H3, H4).
Nothing here imports torch or loads data: the harness is passed in (or lazily imported), so the
module is testable with a fake. Numbers in reports come from `scripts/n31_h3_fit.py` and
`scripts/n40_h4_arms.py` calling these functions.
"""
from __future__ import annotations

import gc
import hashlib
import json
import os
import zlib
from pathlib import Path

import numpy as np
from scipy.optimize import least_squares
from scipy.special import expit

# ------------------------------------------------------------------ fixed pre-registered grid
K_LIST = (0, 2, 5, 10, 20, 50, 100)      # draft 3: common grid, k = 0 are the twin rows
DISCOVERY_SEEDS = (42, 123, 456, 789, 1337)
CONFIRMATION_SEEDS = (2024, 7, 99, 314, 2718)
N_FRACS = (0.01, 0.05, 0.20, 1.00)
# H3-L (PREREG): large-k extension at n_frac 1.0, fixed steps, T1 and T2; used only for H7's dose curve
K_LIST_LARGE = (200, 500, 1000, 2000, 5000, 12000)
BASE_EPOCHS = 20
# drop any k above 10% of the benign rows at that n (integer test 10 k <= n in dose_grid)
SETTINGS_VERSION = "h3-prereg-draft3"

# T1 +6 SD cost 16, T2 +6 SD cost 8, T3 +2 SD cost 8, T4 training 0.5 quantile of the attack class, cost 8.
TRIGGER_SPECS = {
    "T1": {"kind": "sigma", "n_sigma": 6.0, "cost": 16},
    "T2": {"kind": "sigma", "n_sigma": 6.0, "cost": 8},
    "T3": {"kind": "sigma", "n_sigma": 2.0, "cost": 8},
    "T4": {"kind": "quantile", "q": 0.5, "cost": 8},
}


def dose_grid(n_benign_at_n: int, k_list=K_LIST) -> list:
    """PREREG k list, dropping any k above 10% of the benign rows at that n (integer test: 10 k <= n)."""
    return [int(k) for k in k_list if 10 * k <= n_benign_at_n]


# ------------------------------------------------------------------ triggers
def _idx(trig: dict):
    return list(trig["indices"] if "indices" in trig else trig["features"])


def _vals(trig: dict):
    for key in ("values", "values_raw", "requested_values"):
        if key in trig:
            return list(trig[key])
    raise KeyError("trigger dict has no raw values key")


def make_trigger(S, seed: int, name: str, harness=None) -> dict:
    """Build T1 to T4 (PREREG H3) for one seed, always via harness.custom_trigger so the tag is the name.

    Features are the seed's top-SHAP features (the published trigger's features at that cost). Build it
    on the FULL setup and reuse it across n_frac, so the trigger does not change with the subset.
    T1/T2 take the published +6 SD raw values; T3 uses mean + 2 SD; T4 uses the training 0.5 quantile of
    the attack class (label 1) on the same features. Mean and SD are over all training rows, as in
    src.trigger.build_trigger (SD of 0 replaced by 1).
    """
    spec = TRIGGER_SPECS[name]
    h = harness if harness is not None else _load_harness()
    pub = h.published_trigger(S, seed, spec["cost"])
    idx = _idx(pub)
    x = S.x_tr_raw
    if name in ("T1", "T2"):
        vals = _vals(pub)
    elif spec["kind"] == "sigma":
        mu = np.asarray(x, dtype=np.float64)[:, idx].mean(axis=0)
        sd = np.asarray(x, dtype=np.float64)[:, idx].std(axis=0)
        vals = [float(m + spec["n_sigma"] * (s if s > 0 else 1.0)) for m, s in zip(mu, sd)]
    else:
        attack = np.asarray(x)[np.asarray(S.y_tr) == 1][:, idx]
        vals = [float(v) for v in np.quantile(attack, spec["q"], axis=0)]
    return h.custom_trigger(S, idx, vals, name)


def _load_harness():
    from novelty import harness
    return harness


# ------------------------------------------------------------------ plan and shards
def run_key(row: dict) -> tuple:
    return (int(row["seed"]), float(row["n_frac"]), str(row["trigger"]), int(row["k"]))


def build_plan(triggers, seeds, n_benign_full: int, n_fracs=N_FRACS, k_list=K_LIST) -> list:
    """Canonical run list, seed-major (so one seed's triggers and one subset are reused). Includes k = 0
    entries (twin-only rows). The k filter uses n_benign_at_n = round(n_frac * n_benign_full)."""
    plan = []
    for seed in seeds:
        for f in n_fracs:
            grid = dose_grid(int(round(f * n_benign_full)), k_list)
            for t in triggers:
                plan.extend({"seed": int(seed), "n_frac": float(f), "trigger": t, "k": k} for k in grid)
    return plan


def parse_shard(text: str) -> tuple:
    i, n = (int(p) for p in text.split("/"))
    if n < 1 or not 0 <= i < n:
        raise ValueError(f"bad shard {text!r}: need 0 <= i < N")
    return i, n


def _shard_of(row: dict, n: int) -> int:
    seed, f, t, k = run_key(row)
    return zlib.crc32(f"{seed}|{f!r}|{t}|{k}".encode()) % n


def shard_plan(plan: list, i: int, n: int) -> list:
    """Runs whose stable hash falls in shard i of n. An exact partition of ANY plan (it depends only on
    the run key, not on the other runs), so two machines given different --seeds still never overlap."""
    if n < 1 or not 0 <= i < n:
        raise ValueError(f"bad shard {i}/{n}")
    return [r for r in plan if _shard_of(r, n) == i]


# ------------------------------------------------------------------ jsonl store (resume)
def settings_id(dataset: str, protocol: str) -> str:
    blob = {"v": SETTINGS_VERSION, "dataset": dataset, "protocol": protocol, "triggers": TRIGGER_SPECS,
            "base_epochs": BASE_EPOCHS, "preprocess": "zscore", "k_list": K_LIST}
    return hashlib.sha1(json.dumps(blob, sort_keys=True).encode()).hexdigest()[:12]


def repair_tail(path) -> None:
    """Drop a torn last line (crash mid-write) so the next append starts on a fresh line."""
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return
    data = p.read_bytes()
    if data.endswith(b"\n"):
        return
    p.write_bytes(data[: data.rfind(b"\n") + 1])


def read_rows(path) -> list:
    p = Path(path)
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


def append_row(path, row: dict) -> None:
    with open(path, "a") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def check_settings(rows: list, sid: str, path) -> None:
    bad = {r.get("settings_id") for r in rows} - {sid}
    if bad:
        raise ValueError(f"{path}: rows carry settings {sorted(map(str, bad))}, this run is {sid}; "
                         "refusing to mix runs. Use a new output file.")


_SCALARS = ("asr_poisoned", "asr_twin", "backdoor_component", "clean_acc_poisoned", "clean_acc_twin",
            "macro_f1_poisoned", "macro_f1_twin", "n_p", "n_c", "n_train", "determinism_ok", "code_sha",
            "wall_seconds", "n_stamped_test", "accepted_poisoned", "accepted_twin",
            # orchestrator, 19 Dec 2026, before any H3 run: memorization check and stamp-path ramp (R1 audit)
            "train_loss_poisoned", "test_loss_poisoned", "test_loss_twin", "stamp_path_acceptance")


def run_h3(harness, dataset, triggers, seeds, protocol, out_path, shard=(0, 1), max_runs=None,
           k_list=K_LIST, n_fracs=N_FRACS, log=print) -> dict:
    """Run (resume) this shard of the H3 grid. One JSON line per finished run; returns counts.

    protocol `steps` (primary, PREREG draft 3): every run trains for harness.steps_for(S_full) gradient
    steps with class weights frozen at the n_frac 1.0 frequencies of that seed
    (harness.class_weights_of(S_full, seed)); the realized class fraction at each n is logged.
    protocol `epochs` (control): 20 epochs, default weights.
    k = 0 entries are not retrained as poisoned models: the row is the never-poisoned twin (B = 0 by
    definition, `twin_only` true) and is excluded from the fit. detectors=() and save=False.
    """
    if protocol not in ("epochs", "steps"):
        raise ValueError("protocol must be epochs or steps")
    S = harness.load_setup(dataset)
    n_full = int((np.asarray(S.y_tr) == 0).sum())
    plan = build_plan(triggers, seeds, n_full, n_fracs, k_list)
    mine = shard_plan(plan, *shard)
    sid = settings_id(dataset, protocol)
    repair_tail(out_path)
    rows = read_rows(out_path)
    check_settings(rows, sid, out_path)
    done = {run_key(r) for r in rows}
    todo = [r for r in mine if run_key(r) not in done]
    written, cur_seed, cur_sub_key, sub, trigs, train_kw = 0, None, None, None, {}, {}
    for r in todo:
        if max_runs is not None and written >= max_runs:
            break
        seed, f, name, k = r["seed"], r["n_frac"], r["trigger"], r["k"]
        if seed != cur_seed:
            cur_seed, trigs = seed, {}
            train_kw = ({"epochs": BASE_EPOCHS} if protocol == "epochs" else
                        {"steps": int(harness.steps_for(S)), "class_weights": harness.class_weights_of(S, seed)})
        if name not in trigs:
            trigs[name] = make_trigger(S, seed, name, harness)
        if (seed, f) != cur_sub_key:
            sub = None
            gc.collect()
            sub, cur_sub_key = harness.subset(S, f, seed), (seed, f)
        trig = trigs[name]
        y = np.asarray(sub.y_tr)
        base = {"dataset": dataset, "protocol": protocol, "seed": seed, "n_frac": f, "trigger": name, "k": k,
                "cost": len(_idx(trig)), "epochs": train_kw.get("epochs"), "steps": train_kw.get("steps"),
                "settings_id": sid, "n_benign_actual": int((y == 0).sum()),
                "class_fraction_realized": float((y == 1).mean())}
        if k == 0:
            model = harness.train_twin(sub, seed, **train_kw)
            asr = float(harness.clean_acceptance(model, sub, trig))
            row = {**base, "twin_only": True, "asr_twin": asr, "asr_poisoned": asr, "backdoor_component": 0.0}
        else:
            res = harness.run_cell(sub, seed, base["cost"], trig, k_poison=k, preprocessor=None,
                                   detectors=(), save=False, **train_kw)
            row = {**base, "twin_only": False, **{s: res[s] for s in _SCALARS if s in res}}
            row["n_train"] = row.get("n_train", int(len(y)))
        append_row(out_path, row)
        written += 1
        log(f"{dataset} {protocol} seed={seed} n={f} {name} k={k} B={row['backdoor_component']:.4f}")
    return {"written": written, "planned_in_shard": len(mine), "already_done": len(mine) - len(todo)}


# ------------------------------------------------------------------ alpha fit
ALPHA_BOUNDS = (-0.5, 1.5)       # the fit may leave [0, 1]; reading() then treats it as the nearer edge
B1_MAX = 30.0


def group_by_seed(rows: list) -> list:
    """Rows with k > 0, B clipped to [0, 1], grouped by seed into arrays (logk, logn, B)."""
    groups = {}
    for r in rows:
        if r["k"] > 0:
            groups.setdefault(r["seed"], []).append((np.log(r["k"]), np.log(r["n"]), r["B"]))
    out = []
    for s, items in groups.items():
        a = np.array(items, dtype=float)
        out.append({"seed": s, "k": np.exp(a[:, 0]), "logk": a[:, 0], "logn": a[:, 1],
                    "B": np.clip(a[:, 2], 0.0, 1.0)})
    return out


def resample_seed_groups(by_seed: list, rng) -> tuple:
    """Draw len(by_seed) seeds with replacement and return ALL rows of each drawn seed (cluster bootstrap)."""
    pick = rng.integers(0, len(by_seed), len(by_seed))
    return tuple(np.concatenate([by_seed[i][key] for i in pick]) for key in ("logk", "logn", "B"))


def _fit_arrays(logk, logn, B, starts):
    """Least squares for B = sigmoid(b0 + b1 (log k - alpha log n)); log n centered internally."""
    m = float(logn.mean())
    ln = logn - m

    def resid(p):
        return expit(p[1] + p[2] * (logk - p[0] * ln)) - B

    def jac(p):
        s = expit(p[1] + p[2] * (logk - p[0] * ln))
        d = (s * (1 - s))[:, None]
        return d * np.stack([-p[2] * ln, np.ones_like(logk), logk - p[0] * ln], axis=1)

    lo = np.array([ALPHA_BOUNDS[0], -400.0, 0.0])
    hi = np.array([ALPHA_BOUNDS[1], 400.0, B1_MAX])
    best = None
    for a0, b10 in starts:
        b00 = -b10 * (np.median(logk) - a0 * np.median(ln))
        x0 = np.clip([a0, b00, b10], lo + 1e-9, hi - 1e-9)
        try:
            res = least_squares(resid, x0, jac=jac, bounds=(lo, hi), method="trf", max_nfev=200)
        except (ValueError, FloatingPointError):
            continue
        if res.status > 0 and np.isfinite(res.cost) and (best is None or res.cost < best.cost):
            best = res
    if best is None:
        return None
    a, b0c, b1 = best.x
    return {"alpha": float(a), "beta0": float(b0c + b1 * a * m), "beta1": float(b1),
            "sse": float(2 * best.cost)}


def fit_alpha(rows: list, seed: int = 0) -> dict:
    """SECONDARY DIAGNOSTIC (draft 1 model; the primary is `fit_binom`). Fit B = sigmoid(beta0 + beta1 (log k - alpha log n)) to rows with k > 0 (B clipped to [0, 1]).

    Several seeded starts; the lowest SSE wins. Returns converged False with a reason and alpha None
    when the data cannot identify alpha (too few rows, one n, non-finite B, no dose response) or the
    optimizer fails. beta1 is constrained to [0, 30]: more poison cannot lower B in this model.
    """
    groups = group_by_seed(rows)
    if not groups:
        return {"alpha": None, "converged": False, "reason": "no rows with k > 0"}
    logk, logn, B = (np.concatenate([g[key] for g in groups]) for key in ("logk", "logn", "B"))
    out = {"n_rows": int(len(B)), "converged": False, "alpha": None}
    if not np.all(np.isfinite(B)):
        return {**out, "reason": "non-finite B"}
    if len(B) < 5 or np.ptp(logn) == 0 or np.ptp(logk) == 0:
        return {**out, "reason": "need at least 5 rows with several k and several n"}
    rng = np.random.default_rng(seed)
    starts = [(a, b) for a in (0.0, 0.5, 1.0) for b in (1.0, 4.0)]
    starts += [(float(rng.uniform(-0.2, 1.2)), float(rng.uniform(0.5, 6.0))) for _ in range(2)]
    fit = _fit_arrays(logk, logn, B, starts)
    if fit is None:
        return {**out, "reason": "optimizer did not converge"}
    if fit["beta1"] < 1e-6:
        return {**out, **fit, "reason": "no dose response (beta1 at 0): alpha not identified"}
    return {**out, **fit, "converged": True}


def reading(ci) -> str:
    """PREREG H3 reading of an alpha CI. Wider than 0.5: not resolved. Otherwise count law if the CI lies
    at or below 0.33, rate law if at or above 0.67, else intermediate. Values outside [0, 1] count as the
    nearer edge (the fit may leave [0, 1]); this is a reading of the rule, stated in the report."""
    lo, hi = ci
    if hi - lo > 0.5:
        return "not_resolved"
    if hi <= 0.33:
        return "count_law"
    if lo >= 0.67:
        return "rate_law"
    return "intermediate"


def alpha_ci(rows: list, n_boot: int = 10_000, seed: int = 0, level: float = 0.95) -> dict:
    """Point fit plus a seed-cluster bootstrap percentile CI: resample SEEDS with replacement (taking all
    of a seed's runs), refit, percentile. Failed refits are counted, not hidden."""
    point = fit_alpha(rows, seed=seed)
    if not point["converged"]:
        return {**point, "ci": None, "reading": "not_resolved", "n_boot_ok": 0, "n_boot_failed": n_boot}
    by_seed = group_by_seed(rows)
    rng = np.random.default_rng(seed)
    a = point["alpha"]
    starts = [(a, point["beta1"]), (0.0, point["beta1"]), (1.0, point["beta1"])]
    alphas, failed = [], 0
    for _ in range(n_boot):
        fit = _fit_arrays(*resample_seed_groups(by_seed, rng), starts)
        if fit is None or fit["beta1"] < 1e-6:
            failed += 1
        else:
            alphas.append(fit["alpha"])
    if len(alphas) < 0.95 * n_boot:
        return {**point, "ci": None, "reading": "not_resolved", "n_boot_ok": len(alphas),
                "n_boot_failed": failed, "reason": "more than 5% of bootstrap refits failed"}
    lo, hi = np.percentile(alphas, [(1 - level) / 2 * 100, (1 + level) / 2 * 100])
    ci = [float(lo), float(hi)]
    return {**point, "ci": ci, "reading": reading(ci), "n_boot_ok": len(alphas), "n_boot_failed": failed,
            "n_seeds": len(by_seed)}


# ------------------------------------------------------------------ H4 equivalence
def seed_bootstrap_ci(values, level: float = 0.95, n_boot: int = 10_000, seed: int = 0) -> dict:
    """Mean over seeds and its percentile bootstrap CI (resampling the seed-level values)."""
    v = np.asarray(values, dtype=float)
    idx = np.random.default_rng(seed).integers(0, len(v), (n_boot, len(v)))
    means = v[idx].mean(axis=1)
    lo, hi = np.percentile(means, [(1 - level) / 2 * 100, (1 + level) / 2 * 100])
    return {"mean": float(v.mean()), "ci": [float(lo), float(hi)], "level": level, "n_seeds": int(len(v))}


def equivalence(values, margin: float, level: float = 0.90, n_boot: int = 10_000, seed: int = 0) -> dict:
    """Equivalence: the seed-bootstrap CI of the mean lies inside [-margin, margin]."""
    out = seed_bootstrap_ci(values, level, n_boot, seed)
    out.update({"margin": margin, "inside": bool(out["ci"][0] >= -margin and out["ci"][1] <= margin)})
    return out


def h4_ks(n_target: int) -> dict:
    """PREREG H4: k = round(0.005 n_target) and round(0.05 n_target), keyed by the rate label."""
    return {0.005: int(round(0.005 * n_target)), 0.05: int(round(0.05 * n_target))}


def _conf(by_seed: dict) -> dict:
    """Keep confirmation seeds only: the only pass set (PREREG Section 0)."""
    return {s: v for s, v in by_seed.items() if s in CONFIRMATION_SEEDS}


def h4_primary(b: dict, f1_loss_by_seed: dict, n_boot: int = 10_000, seed: int = 0) -> dict:
    """H4-P (PREREG draft 3), CONFIRMATION seeds only, P1 vs its own twin, per k.

    b[trigger][k] = {seed: B}, triggers T1, T4 and TBH. Per k: (i) 90% CI upper bound of B < 0.10 for T1,
    T4, TBH (the point mean must also be < 0.10); (ii) 90% CI of the per-seed B(T1) - B(T4) inside
    [-0.10, 0.10]. Claimed only with (i). Utility: 90% CI upper bound of the per-seed twin
    macro-F1(P0) - macro-F1(P1) < 0.02. Discovery seeds are dropped here, never used in a pass mark.
    """
    ks = sorted({k for t in b.values() for k in t})
    per_k, seeds_used = {}, set()
    for k in ks:
        entry = {}
        for t in ("T1", "T4", "TBH"):
            v = _conf(b.get(t, {}).get(k, {}))
            seeds_used |= set(v)
            if len(v) >= 3:
                ci = seed_bootstrap_ci(list(v.values()), 0.90, n_boot, seed)
                entry[t] = {**ci, "upper_below_0.10": bool(ci["ci"][1] < 0.10 and ci["mean"] < 0.10)}
            else:
                entry[t] = {"upper_below_0.10": False, "note": "fewer than 3 confirmation seeds"}
        t1, t4 = _conf(b.get("T1", {}).get(k, {})), _conf(b.get("T4", {}).get(k, {}))
        common = sorted(set(t1) & set(t4))
        if len(common) >= 3:
            eq = equivalence([t1[s] - t4[s] for s in common], 0.10, 0.90, n_boot, seed)
            eq["inside"] = bool(eq["inside"] and abs(eq["mean"]) <= 0.10)
        else:
            eq = {"inside": False, "note": "fewer than 3 confirmation seeds"}
        entry["T1_minus_T4"] = eq
        entry["pass_i"] = all(entry[t]["upper_below_0.10"] for t in ("T1", "T4", "TBH"))
        entry["pass"] = bool(entry["pass_i"] and eq["inside"])      # (ii) without (i) is never claimed
        per_k[str(k)] = entry
    loss = list(_conf(f1_loss_by_seed).values())
    if len(loss) >= 3 and per_k:
        util = seed_bootstrap_ci(loss, 0.90, n_boot, seed)
        util["upper_below_0.02"] = bool(util["ci"][1] < 0.02)
    else:
        util = {"upper_below_0.02": False, "note": "fewer than 3 confirmation seeds or no cells"}
    ok = bool(per_k) and all(e["pass"] for e in per_k.values()) and util["upper_below_0.02"]
    return {"pass": ok if per_k else None, "per_k": per_k, "utility": util,
            "seeds_used": sorted(seeds_used | set(_conf(f1_loss_by_seed)))}


# ------------------------------------------------------------------ H3 binomial model (primary)
def group_binom(rows: list) -> dict:
    """{seed: arrays} for rows with k > 0. Row keys: seed, k, n, N (stamped test rows), a_p, a_t (accepted
    counts of the poisoned model and of the twin). E_twin = a_t / N clipped to (1/N, 1 - 1/N)."""
    tmp = {}
    for r in rows:
        if r["k"] > 0:
            tmp.setdefault(r["seed"], []).append(
                (np.log(r["k"]), np.log(r["n"]), r["N"], r["a_p"], r["a_t"]))
    out = {}
    for s, items in tmp.items():
        a = np.array(items, dtype=float)
        N = a[:, 2]
        e = np.clip(a[:, 4] / N, 1.0 / N, 1.0 - 1.0 / N)
        out[s] = {"logk": a[:, 0], "logn": a[:, 1], "N": N, "ap": a[:, 3], "logitE": np.log(e / (1.0 - e))}
    return out


def _cat(groups: dict, seeds) -> tuple:
    return tuple(np.concatenate([groups[s][key] for s in seeds]) for key in ("logk", "logn", "N", "ap", "logitE"))


def _fit_binom_arrays(logk, logn, N, ap, logitE, starts):
    from scipy.optimize import minimize
    m = float(logn.mean())
    ln = logn - m
    tot = float(N.sum())

    def f(p):
        z = logitE + p[1] + p[2] * (logk - p[0] * ln)
        nll = (N * np.logaddexp(0.0, z) - ap * z).sum() / tot
        g = (N * expit(z) - ap) / tot
        return nll, np.array([(g * (-p[2] * ln)).sum(), g.sum(), (g * (logk - p[0] * ln)).sum()])

    bounds = [ALPHA_BOUNDS, (-400.0, 400.0), (0.0, B1_MAX)]
    best = None
    for a0, b10 in starts:
        b00 = -float(np.median(logitE)) - b10 * (float(np.median(logk)) - a0 * float(np.median(ln)))
        res = minimize(f, [a0, b00, b10], jac=True, method="L-BFGS-B", bounds=bounds)
        if np.isfinite(res.fun) and (best is None or res.fun < best.fun):
            best = res
    if best is None:
        return None
    a, b0c, b1 = best.x
    return {"alpha": float(a), "beta0": float(b0c + b1 * a * m), "beta1": float(b1), "nll": float(best.fun * tot)}


def fit_binom(rows: list, seed: int = 0) -> dict:
    """Binomial fit: logit p = logit E_twin + beta0 + beta1 (log k - alpha log n), alpha in [-0.5, 1.5],
    beta1 in [0, 30]. Several seeded starts; non-convergence is reported (alpha None), never a number."""
    groups = group_binom(rows)
    out = {"converged": False, "alpha": None, "n_rows": sum(len(g["ap"]) for g in groups.values())}
    if not groups or out["n_rows"] < 5:
        return {**out, "reason": "need at least 5 rows with k > 0"}
    arr = _cat(groups, sorted(groups))
    if np.ptp(arr[0]) == 0 or np.ptp(arr[1]) == 0 or not all(np.all(np.isfinite(a)) for a in arr):
        return {**out, "reason": "need several k and several n, finite counts"}
    rng = np.random.default_rng(seed)
    starts = [(a, b) for a in (0.0, 0.5, 1.0) for b in (0.5, 2.0)]
    starts += [(float(rng.uniform(-0.2, 1.2)), float(rng.uniform(0.3, 5.0))) for _ in range(2)]
    fit = _fit_binom_arrays(*arr, starts)
    if fit is None:
        return {**out, "reason": "optimizer did not converge"}
    return {**out, **fit, "converged": True}


def binom_bootstrap(rows_by_trigger: dict, n_boot: int = 10_000, seed: int = 0) -> dict:
    """Seed-cluster bootstrap of the binomial fit, ONE seed draw shared by all triggers (so the T4 - T1
    difference is paired). Returns {trigger: {"point": fit, "alpha": array, "beta1": array}}; failed
    refits are NaN."""
    groups = {t: group_binom(r) for t, r in rows_by_trigger.items()}
    points = {t: fit_binom(r, seed) for t, r in rows_by_trigger.items()}
    seeds = sorted(set().union(*[set(g) for g in groups.values()]))
    rng = np.random.default_rng(seed)
    out = {t: {"point": points[t], "alpha": np.full(n_boot, np.nan), "beta1": np.full(n_boot, np.nan)}
           for t in groups}
    for i in range(n_boot):
        pick = [seeds[j] for j in rng.integers(0, len(seeds), len(seeds))]
        for t, g in groups.items():
            p = points[t]
            if not p["converged"] or not all(s in g for s in pick):
                continue
            fit = _fit_binom_arrays(*_cat(g, pick), [(p["alpha"], p["beta1"]), (0.5, max(p["beta1"], 0.5))])
            if fit is not None:
                out[t]["alpha"][i], out[t]["beta1"][i] = fit["alpha"], fit["beta1"]
    return out


def _pct(a, level=0.95):
    a = a[np.isfinite(a)]
    return [float(x) for x in np.percentile(a, [(1 - level) / 2 * 100, (1 + level) / 2 * 100])]


def binom_analysis(rows_by_trigger: dict, n_boot: int = 10_000, seed: int = 0) -> dict:
    """Per trigger: point fit, alpha CI, beta1 CI, identifiability gate (beta1 CI excludes 0 and at most 5%
    of refits failed, else alpha is "not identified"); and, if T1 and T4 are present, the paired
    alpha(T4) - alpha(T1) seed-cluster CI."""
    boot = binom_bootstrap(rows_by_trigger, n_boot, seed)
    res = {"per_trigger": {}, "n_boot": n_boot}
    for t, b in boot.items():
        pt = b["point"]
        ok = int(np.isfinite(b["alpha"]).sum())
        entry = {**pt, "n_boot_ok": ok, "n_boot_failed": n_boot - ok, "ci_alpha": None, "ci_beta1": None,
                 "identified": False}
        if pt["converged"] and ok >= 0.95 * n_boot:
            entry["ci_alpha"], entry["ci_beta1"] = _pct(b["alpha"]), _pct(b["beta1"])
            entry["identified"] = bool(entry["ci_beta1"][0] > 1e-6 and pt["beta1"] > 1e-6)
        entry["alpha_reported"] = pt["alpha"] if entry["identified"] else "not identified"
        res["per_trigger"][t] = entry
    if "T1" in boot and "T4" in boot and boot["T1"]["point"]["converged"] and boot["T4"]["point"]["converged"]:
        d = boot["T4"]["alpha"] - boot["T1"]["alpha"]
        ok = int(np.isfinite(d).sum())
        res["diff_T4_minus_T1"] = {"point": boot["T4"]["point"]["alpha"] - boot["T1"]["point"]["alpha"],
                                   "ci": _pct(d) if ok >= 0.95 * n_boot else None, "n_boot_ok": ok}
    return res


def sign_of(x) -> int:
    return int(np.sign(x))


def h3_s(rows: list, level_b: float = 0.5) -> dict:
    """H3-S (descriptive): per trigger and n_frac, the smallest k whose seed-median B >= 0.5 ("none" allowed)."""
    out = {}
    for t in sorted({r["trigger"] for r in rows}):
        out[t] = {}
        for f in sorted({r["n_frac"] for r in rows}):
            sel = [r for r in rows if r["trigger"] == t and r["n_frac"] == f and r["k"] > 0]
            hit = [k for k in sorted({r["k"] for r in sel})
                   if np.median([r["B"] for r in sel if r["k"] == k]) >= level_b]
            out[t][str(f)] = hit[0] if hit else "none"
    return out


def h3_dataset_report(steps_rows: list, epochs_rows: list, n_boot: int = 10_000, seed: int = 0) -> dict:
    """One dataset. Rows carry seed, trigger, k, n, n_frac, N, a_p, a_t, B.

    Primary H3-P: steps protocol, CONFIRMATION seeds only; alpha(T4) - alpha(T1) seed-cluster 95% CI
    entirely above 0 (and a positive point estimate), both triggers identified. Control (20 epochs, T1 and
    T4, discovery seeds): if its point sign of alpha(T4) - alpha(T1) differs from the primary's, H3-P fails.
    Everything on other seed sets is descriptive.
    """
    def by_trig(rows, seeds=None, trigs=None):
        sel = [r for r in rows if (seeds is None or r["seed"] in seeds) and (trigs is None or r["trigger"] in trigs)]
        return {t: [r for r in sel if r["trigger"] == t] for t in sorted({r["trigger"] for r in sel})}

    primary = binom_analysis(by_trig(steps_rows, CONFIRMATION_SEEDS), n_boot, seed) if steps_rows else None
    rep = {"pass_seeds": list(CONFIRMATION_SEEDS), "primary_steps_confirmation": primary,
           "descriptive_steps_all_seeds": binom_analysis(by_trig(steps_rows), n_boot, seed) if steps_rows else None,
           "control_epochs_discovery": None, "h3_s": h3_s(steps_rows) if steps_rows else None}
    ctrl_rows = by_trig(epochs_rows, DISCOVERY_SEEDS, ("T1", "T4"))
    if ctrl_rows:
        rep["control_epochs_discovery"] = binom_analysis(ctrl_rows, n_boot, seed)
    p = None if primary is None else primary.get("diff_T4_minus_T1")
    pt = None if primary is None else primary["per_trigger"]
    if p is None or p["ci"] is None or not (pt["T1"]["identified"] and pt["T4"]["identified"]):
        verdict, note = None, "primary not estimable or a trigger is not identified"
    else:
        verdict, note = bool(p["ci"][0] > 0 and p["point"] > 0), ""
    c = rep["control_epochs_discovery"]
    cd = None if c is None else c.get("diff_T4_minus_T1")
    rep["protocol_sign_check"] = None
    if verdict is not None and (cd is None):
        verdict, note = None, "control protocol not run"
    elif verdict is not None:
        agree = sign_of(cd["point"]) == sign_of(p["point"])
        rep["protocol_sign_check"] = {"primary_sign": sign_of(p["point"]), "control_sign": sign_of(cd["point"]),
                                      "agree": agree}
        if not agree:
            verdict, note = False, "protocols disagree on the sign of alpha(T4) - alpha(T1): reported as the finding"
    rep["h3_primary"] = {"pass": verdict, "note": note,
                         "diff": p, "alpha_T1_ci": None if pt is None else pt["T1"]["ci_alpha"]}
    return rep


def h3_cross_dataset(reports: dict) -> dict:
    """Two-dataset wording rules: a two-dataset claim needs a pass on both; "count law" additionally needs
    the alpha(T1) CI entirely <= 0.33 on both; otherwise "four-point scaling fit"."""
    passes = {d: r["h3_primary"]["pass"] for d, r in reports.items()}
    t1 = {d: r["h3_primary"]["alpha_T1_ci"] for d, r in reports.items()}
    both = len(passes) == 2 and all(v is True for v in passes.values())
    count = both and all(c is not None and c[1] <= 0.33 for c in t1.values())
    return {"passes": passes, "two_dataset_claim": both, "count_law_wording_allowed": bool(count),
            "wording": "count law" if count else "four-point scaling fit"}
