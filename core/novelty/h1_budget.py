"""H1: the fixed-budget identity and the step-ROC law (pure functions, no I/O).

Setting. A scored class has n_p poison rows and n_c clean rows (n = n_p + n_c). The detector flags the m
highest scores, m = ceil(c * n_p) (the paper rule, c = 1.5). Let TP and FP be the flagged poison and clean
rows, R = TP / n_p (recall) and F = FP / n_c (false-positive rate, divided by the CLEAN rows only).

Identity (exact, no assumption).  m = TP + FP  =>  R + F * (n_c / n_p) = m / n_p  =>
    R = m / n_p - F * n_c / n_p.
`identity_check` returns R_obs minus the right-hand side; it is 0 up to float error in every correct run.

Budget size, and a real discrepancy. The code that produced the published numbers
(`src.detectors.spectral.flag_by_scores`) computes m = ceil(c * (n_p / n) * n) in floating point. When c * n_p
is an integer, float noise in (n_p / n) * n can push the ceiling one higher than ceil(c * n_p) (for n = 114445
and n_p = 472, 709 instead of 708; about one parameter combination in ten in a scan of 6,000). So
`budget_size(..., rule="paper")` reproduces the code's m and `rule="exact"` gives ceil(c * n_p). The gate
H1-0 must use the rule that generated the data ("paper"); the exact rule leaves a residual of 1 / n_p in those
runs. This is a finding about the pre-registration text (m = ceil(1.5 n_p)), not a bug in the harness.

Step-ROC predictor (draft 3). If the ROC were a single step (a clean fraction 1 - AUC outscores every poison
row, and poison otherwise leads), the budget identity gives R = m / n_p - (1 - AUC) * n_c / n_p, clipped to
[0, 1], with m the number of rows ACTUALLY flagged (not c * n_p; the two differ by one in some runs).
`step_roc_predict`, `guarantee_bound` and `binormal_predict` all take m; below, c stands for m / n_p.

Guarantee bound (shape-free). Claim: for ANY ROC with area AUC that passes through the operating point
(F0, R0), R0 >= ((1 + c) - sqrt((c - 1)^2 + 4K)) / 2 with K = (1 - AUC) * n_c / n_p.
Derivation. 1 - AUC is the area above the ROC. A ROC is non-decreasing, so for F < F0 it satisfies R <= R0,
hence the area above it contains the rectangle [0, F0] x [R0, 1]: 1 - AUC >= F0 * (1 - R0). The identity puts
the operating point on the line R0 + F0 * r = c with r = n_c / n_p, so F0 = (c - R0) / r and
K = (1 - AUC) * r >= (c - R0) * (1 - R0). With u = 1 - R0 this is u^2 + (c - 1) u - K <= 0, i.e.
u <= (-(c - 1) + sqrt((c - 1)^2 + 4K)) / 2, which is R0 >= ((1 + c) - sqrt((c - 1)^2 + 4K)) / 2. Nothing about
the ROC's shape was used, only monotonicity. The bound is tight: the ROC (0,0) -> (0,R0) -> (F0,R0) -> (F0,1)
-> (1,1) attains it (tested).
Caveat found while checking it (tested as a counterexample): the point must lie ON the average-rank ROC. If a
tie straddles the cut-off and is broken against the defender (all tied clean rows flagged first), the realized
point lies below the tie diagonal and the bound can fail: all scores equal, n_p = 100, n_c = 120, c = 1.5 gives
R = 0.30 against a bound of 0.436. With continuous scores (no ties at the cut) or random tie-breaking in
expectation, it holds. Spectral scores are float64 projections, so real ties at the cut are not expected.

Ties in the ROC and in AUC: average rank. `auc_from_scores` is the Mann-Whitney statistic with tied scores
given their average rank (a tied poison/clean pair counts 1/2). `roc_from_scores` emits one point per DISTINCT
score and joins them by straight lines, so tied groups are crossed on the diagonal; the trapezoid area equals
`auc_from_scores` exactly. Poison is the positive class; higher score = more suspicious.

Binormal comparison predictor: equal-variance binormal ROC, d' = sqrt(2) * Phi^-1(AUC); the flagged point
solves Phi(d' - t) + r * Phi(-t) = c for the threshold t; R = Phi(d' - t).
"""
from __future__ import annotations

import math

import numpy as np
from scipy.optimize import brentq
from scipy.stats import beta, norm, rankdata, spearmanr

from src.detectors.spectral import flag_by_scores


# ---------------------------------------------------------------- ROC, AUC, budget

def auc_from_scores(scores, is_poison) -> float:
    """Mann-Whitney AUC, poison positive, ties by average rank."""
    s = np.asarray(scores, dtype=float)
    p = np.asarray(is_poison, dtype=bool)
    n_p, n_c = int(p.sum()), int((~p).sum())
    ranks = rankdata(s, method="average")
    return float((ranks[p].sum() - n_p * (n_p + 1) / 2.0) / (n_p * n_c))


def roc_from_scores(scores, is_poison):
    """(fpr, tpr) arrays from (0, 0) to (1, 1), one point per distinct score, straight lines between them."""
    s = np.asarray(scores, dtype=float)
    p = np.asarray(is_poison, dtype=bool)
    order = np.argsort(-s, kind="stable")
    s, p = s[order], p[order]
    last_of_group = np.r_[s[1:] != s[:-1], True]
    tp = np.cumsum(p)[last_of_group]
    fp = np.cumsum(~p)[last_of_group]
    fpr = np.r_[0.0, fp / max(int((~p).sum()), 1)]
    tpr = np.r_[0.0, tp / max(int(p.sum()), 1)]
    return fpr, tpr


def budget_size(n_p: int, n_target: int, c: float = 1.5, rule: str = "paper") -> int:
    """Flag budget m. rule="paper": the float expression of flag_by_scores; rule="exact": ceil(c * n_p)."""
    if rule == "exact":
        return int(math.ceil(round(c * n_p, 9)))
    if rule != "paper":
        raise ValueError(rule)
    return max(1, min(int(math.ceil(c * (n_p / n_target) * n_target)), n_target))


def flag_budget(scores, is_poison, c: float = 1.5):
    """(m, recall, fpr) of the harness rule (`flag_by_scores`), fpr divided by the clean rows only."""
    p = np.asarray(is_poison, dtype=bool)
    n_p, n = int(p.sum()), len(p)
    fl = flag_by_scores(np.asarray(scores), n_p / n, c)
    return int(fl.sum()), float((fl & p).sum() / n_p), float((fl & ~p).sum() / (n - n_p))


def identity_check(run: dict, rule: str = "paper", m=None) -> float:
    """R_obs - (m / n_p - FPR * n_c / n_p). `run` carries n_p, n_c, fixed_budget_c, fixed_recall_r5, fixed_fpr_r5.
    m = the number of rows actually flagged when given (draft-3 gate), else the `rule` budget."""
    n_p, n_c = run["n_p"], run["n_c"]
    if m is None:
        m = budget_size(n_p, n_p + n_c, run["fixed_budget_c"], rule)
    return float(run["fixed_recall_r5"] - (m / n_p - run["fixed_fpr_r5"] * n_c / n_p))


def auc_consistency(run: dict, scores, is_poison) -> float:
    """Stored auc_r5 minus the AUC recomputed from the scores (catches polarity and class-swap bugs)."""
    return float(run["auc_r5"] - auc_from_scores(scores, is_poison))


# ---------------------------------------------------------------- predictors

def _K(auc, n_p, n_c):
    return (1.0 - auc) * n_c / n_p


def step_roc_predict(auc, n_p, n_c, m):
    """clip(m / n_p - (1 - AUC) n_c / n_p, 0, 1), m = rows actually flagged."""
    return float(np.clip(m / n_p - _K(auc, n_p, n_c), 0.0, 1.0))


def bound_applies(auc, n_p, n_c, m) -> bool:
    """The shape-free bound is non-vacuous only when K < c = m / n_p."""
    return bool(_K(auc, n_p, n_c) < m / n_p)


def tie_at_cut(scores, m: int) -> bool:
    """True when the m-th and (m+1)-th highest scores are equal (a tie straddles the flag cut-off)."""
    s = np.sort(np.asarray(scores, dtype=float))[::-1]
    return bool(m < len(s) and s[m - 1] == s[m])


def guarantee_bound(auc, n_p, n_c, m):
    """Shape-free lower bound on recall: max(0, ((1 + c) - sqrt((c - 1)^2 + 4K)) / 2), c = m / n_p."""
    c = m / n_p
    K = _K(auc, n_p, n_c)
    return float(max(0.0, ((1.0 + c) - math.sqrt((c - 1.0) ** 2 + 4.0 * K)) / 2.0))


def binormal_predict(auc, n_p, n_c, m):
    """Recall at m flagged rows under an equal-variance binormal ROC with the given AUC (TPR n_p + FPR n_c = m)."""
    r = n_c / n_p
    c = m / n_p
    if c >= 1.0 + r:                       # the budget covers every row
        return 1.0
    a = min(max(float(auc), 1e-9), 1.0 - 1e-9)
    d = math.sqrt(2.0) * norm.ppf(a)
    t = brentq(lambda t: norm.cdf(d - t) + r * norm.cdf(-t) - c, -40.0, 40.0, xtol=1e-12)
    return float(min(max(norm.cdf(d - t), 0.0), 1.0))


def shape_test(roc, auc) -> bool:
    """A step ROC with f = 1 - AUC has TPR(FPR = f/2) <= 0.1 and TPR(FPR = f + (1 - f)/2) >= 0.9."""
    f = 1.0 - auc
    return bool(tpr_at_fpr(roc, f / 2.0) <= 0.1 and tpr_at_fpr(roc, f + (1.0 - f) / 2.0) >= 0.9)


def tpr_at_fpr(roc, fpr_target: float) -> float:
    """Best TPR on the piecewise-linear ROC at FPR <= fpr_target."""
    fpr, tpr = (np.asarray(a, dtype=float) for a in roc)
    i = int(np.searchsorted(fpr, fpr_target, side="right")) - 1
    if i < 0:
        return 0.0
    if i + 1 < len(fpr) and fpr[i + 1] > fpr_target:
        return float(tpr[i] + (tpr[i + 1] - tpr[i]) * (fpr_target - fpr[i]) / (fpr[i + 1] - fpr[i]))
    return float(tpr[i])


def fpr_at_tpr(roc, q: float) -> float:
    """Smallest FPR on the piecewise-linear ROC with TPR >= q (inf if never reached)."""
    fpr, tpr = (np.asarray(a, dtype=float) for a in roc)
    hit = np.flatnonzero(tpr >= q)
    if len(hit) == 0:
        return float("inf")
    i = int(hit[0])
    return 0.0 if i == 0 else float(fpr[i - 1] + (q - tpr[i - 1]) / (tpr[i] - tpr[i - 1]) * (fpr[i] - fpr[i - 1]))


def required_multiplier(roc, q: float, n_p: int, n_c: int) -> float:
    """Smallest budget multiplier c with recall >= q: c = q + FPR_min(q) * n_c / n_p (continuous, no ceiling)."""
    return float(q + fpr_at_tpr(roc, q) * n_c / n_p)


# ---------------------------------------------------------------- statistics shared with H5

def clopper_pearson(k: int, n: int, alpha: float = 0.05):
    """Exact binomial interval."""
    if n == 0:
        return 0.0, 1.0
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return lo, hi


def cluster_bootstrap_idx(clusters, stat_of_idx, n_boot: int = 10000, seed: int = 0, ci: float = 0.95):
    """Percentile CI of stat_of_idx(index array) with whole clusters (seeds) resampled with replacement."""
    clusters = np.asarray(clusters)
    groups = [np.flatnonzero(clusters == u) for u in np.unique(clusters)]
    rng = np.random.default_rng(seed)
    draws = []
    for _ in range(n_boot):
        pick = rng.integers(0, len(groups), len(groups))
        v = stat_of_idx(np.concatenate([groups[i] for i in pick]))
        draws.append(v)
    lo, hi = np.nanpercentile(draws, [(1 - ci) / 2 * 100, (1 + ci) / 2 * 100])
    return float(lo), float(hi)


def seed_cluster_bootstrap(values, seeds, stat, n_boot: int = 10000, seed: int = 0):
    values = np.asarray(values, dtype=float)
    return cluster_bootstrap_idx(seeds, lambda idx: stat(values[idx]), n_boot, seed)


# ---------------------------------------------------------------- H1-P verdict (draft 3)

DISCOVERY_SEEDS = (42, 123, 456, 789, 1337)
CONFIRM_SEEDS = (2024, 7, 99, 314, 2718)
SAT_LO, SAT_HI = 0.05, 0.95          # confirmatory set: non-saturated prediction
HIT_TOL, HIT_MARK, HIT_CI_LO, MAE_CI_HI = 0.05, 0.80, 0.50, 0.08


def dataset_verdict(records, n_boot: int = 10000, seeds=CONFIRM_SEEDS) -> dict:
    """H1-P for one dataset. records: dicts with seed, step, obs, binormal, shape_ok (one per run, all seeds).

    Only runs on `seeds` (confirmation by default) with 0.05 <= step <= 0.95 qualify. A dataset is estimable when
    at least 4 seeds have at least 2 qualifying runs; per-seed hit rate (|obs - step| <= 0.05) and MAE are taken
    over the seed's qualifying runs, and only those usable seeds enter the means and the seed-cluster bootstrap.
    Pass = mean hit >= 0.80 AND hit CI95 lower >= 0.50 AND mean-MAE CI95 upper <= 0.08 AND rival (mean of
    MAE(binormal) - MAE(step) > 0 with CI95 lower > 0) AND not numerical coincidence (fewer than half of the
    qualifying runs are step-shaped).
    """
    q = [r for r in records if r["seed"] in set(seeds) and SAT_LO - 1e-12 <= r["step"] <= SAT_HI + 1e-12]
    by_seed = {}
    for r in q:
        by_seed.setdefault(r["seed"], []).append(r)
    usable = sorted(sd for sd, v in by_seed.items() if len(v) >= 2)
    out = {"n_qualifying_runs": len(q), "seeds_used": usable, "estimable": len(usable) >= 4}
    if not out["estimable"]:
        out["pass"] = None
        return out
    hit = np.array([np.mean([abs(r["obs"] - r["step"]) <= HIT_TOL + 1e-12 for r in by_seed[sd]]) for sd in usable])
    mae_s = np.array([np.mean([abs(r["obs"] - r["step"]) for r in by_seed[sd]]) for sd in usable])
    mae_b = np.array([np.mean([abs(r["obs"] - r["binormal"]) for r in by_seed[sd]]) for sd in usable])
    diff = mae_b - mae_s
    idx = np.arange(len(usable))

    def ci(arr, k):
        return list(cluster_bootstrap_idx(idx, lambda i: float(arr[i].mean()), n_boot, k))

    hit_ci, mae_ci, rival_ci = ci(hit, 0), ci(mae_s, 1), ci(diff, 2)
    shape_share = float(np.mean([bool(r["shape_ok"]) for sd in usable for r in by_seed[sd]]))
    cond = {"hit_rate_mean": bool(hit.mean() >= HIT_MARK), "hit_rate_ci_lower": bool(hit_ci[0] >= HIT_CI_LO),
            "mae_upper": bool(mae_ci[1] <= MAE_CI_HI), "rival": bool(diff.mean() > 0 and rival_ci[0] > 0)}
    coincidence = bool(shape_share < 0.5)
    out.update({"hit_rate_mean": float(hit.mean()), "hit_rate_ci95": hit_ci, "mae_step_mean": float(mae_s.mean()),
                "mae_step_ci95": mae_ci, "mae_binormal_mean": float(mae_b.mean()),
                "rival_diff_mean": float(diff.mean()), "rival_diff_ci95": rival_ci, "shape_share": shape_share,
                "numerical_coincidence": coincidence, "conditions": cond,
                "pass": bool(all(cond.values()) and not coincidence)})
    return out


def h1p_overall(per_dataset: dict) -> bool:
    """H1-P passes if every estimable dataset passes and at least one dataset is estimable."""
    est = [v for v in per_dataset.values() if v["estimable"]]
    return bool(est and all(v["pass"] for v in est))


# ---------------------------------------------------------------- H6 ghost trigger and H8 label-free budget

GHOST_BAND, LEARNED_MIN, GHOST_TWIN_AUC = 0.05, 0.10, 0.85


def ghost_verdict(deltas, twin_aucs, seeds, n_boot: int = 10000) -> dict:
    """H6 mark for one (dataset, group, detector). deltas = AUC(poisoned) - AUC(twin) per run.
    90% seed-cluster CI of the mean delta. "ghost": CI inside [-0.05, 0.05] AND mean twin AUC >= 0.85;
    "learned backdoor": CI lower bound > 0.10; else "mixed". Fewer than 2 seeds: "not estimable"."""
    d = np.asarray(deltas, dtype=float)
    t = np.asarray(twin_aucs, dtype=float)
    seeds = np.asarray(seeds)
    out = {"n_runs": int(len(d)), "n_seeds": int(len(np.unique(seeds)))}
    if out["n_seeds"] < 2:
        return {**out, "label": "not estimable"}
    lo, hi = cluster_bootstrap_idx(seeds, lambda i: float(d[i].mean()), n_boot, 0, ci=0.90)
    out.update({"mean_delta": float(d.mean()), "ci90": [lo, hi], "mean_twin_auc": float(t.mean())})
    if lo >= -GHOST_BAND and hi <= GHOST_BAND and out["mean_twin_auc"] >= GHOST_TWIN_AUC:
        out["label"] = "ghost"
    elif lo > LEARNED_MIN:
        out["label"] = "learned backdoor"
    else:
        out["label"] = "mixed"
    return out


def fisher_z_mean(rhos) -> float:
    z = np.arctanh(np.clip(np.asarray(rhos, dtype=float), -0.999999, 0.999999))
    return float(np.tanh(z.mean()))


def unit_spearman_mark(units: dict, n_boot: int = 10000) -> dict:
    """Spearman(x, y) inside each unit (key -> (x, y)); Fisher-z mean across units; unit-cluster bootstrap 95% CI.
    Units with fewer than 3 points or a constant x or y have an undefined rho and are dropped (counted)."""
    rhos = []
    for x, y in units.values():
        x, y = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
        if len(x) < 3 or np.ptp(x) == 0 or np.ptp(y) == 0:
            continue
        rhos.append(float(spearmanr(x, y).statistic))
    out = {"n_units": len(rhos), "n_dropped": len(units) - len(rhos)}
    if not rhos:
        return {**out, "mean_rho": None, "ci95": None}
    rho = np.array(rhos)
    lo, hi = cluster_bootstrap_idx(np.arange(len(rho)), lambda i: fisher_z_mean(rho[i]), n_boot, 3)
    return {**out, "mean_rho": fisher_z_mean(rho), "ci95": [lo, hi]}
