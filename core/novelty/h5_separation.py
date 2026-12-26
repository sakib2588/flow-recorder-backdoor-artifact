"""H5: Tran et al. (2018) separation condition S against Spectral Signatures failure (pure functions).

S = eps * ||mu_poison - mu_clean||^2 / sigma^2, eps = n_p / n_target, sigma^2 = largest eigenvalue of the
covariance of the CLEAN target-class penultimate activations. Tran's sufficient condition for the top singular
direction to separate poison is S >= 6 (as pre-registered).

Direction conventions (fixed here so the sign cannot flip silently):
- A "failing" run is the positive class for the AUROC; a LOW S is the prediction of failure, so the AUROC uses
  -S as the failure score.
- The classifier "S >= 6" predicts that the detector SUCCEEDS (not failing). Sensitivity is measured over the
  succeeding runs, specificity over the failing runs.
- Spearman(S, ranking AUC) is a descriptive extra (expected positive). Draft 3: H5 is exploratory, no pass mark.
"""
from __future__ import annotations

import numpy as np
from scipy.stats import spearmanr

from novelty.h1_budget import auc_from_scores, cluster_bootstrap_idx

TRAN_THRESHOLD = 6.0
MIN_CLASS = 5


def tran_S(act_poison_mean, act_clean_mean, act_clean_cov, n_p: int, n_target: int) -> float:
    gap = np.asarray(act_poison_mean, dtype=np.float64) - np.asarray(act_clean_mean, dtype=np.float64)
    lam = float(np.linalg.eigvalsh(np.asarray(act_clean_cov, dtype=np.float64))[-1])
    if not lam > 0:
        raise ValueError("clean activation covariance has no positive eigenvalue")
    return float((n_p / n_target) * float(gap @ gap) / lam)


def heldout_tran_S(act_poison_mean, other_clean_means, other_clean_covs, n_p: int, n_target: int) -> float:
    """Seed-held-out S: the clean mean and covariance are averaged over OTHER seeds' runs of the same cell.
    Caveat (reported): the seeds' penultimate spaces are different networks, so units are not aligned."""
    if len(other_clean_means) == 0:
        raise ValueError("no other seeds")
    mu = np.mean(np.asarray(other_clean_means, dtype=np.float64), axis=0)
    cov = np.mean(np.asarray(other_clean_covs, dtype=np.float64), axis=0)
    return tran_S(act_poison_mean, mu, cov, n_p, n_target)


def failing_auroc(S, failing) -> float:
    """AUROC of -S for the failing runs (failing = positive)."""
    return auc_from_scores(-np.asarray(S, dtype=float), np.asarray(failing, dtype=bool))


def threshold_classifier(S, failing, threshold: float = TRAN_THRESHOLD) -> dict:
    S = np.asarray(S, dtype=float)
    failing = np.asarray(failing, dtype=bool)
    pred_ok = S >= threshold
    tp = int((pred_ok & ~failing).sum())
    fn = int((~pred_ok & ~failing).sum())
    tn = int((~pred_ok & failing).sum())
    fp = int((pred_ok & failing).sum())
    return {"threshold": threshold, "tp": tp, "fn": fn, "tn": tn, "fp": fp,
            "sensitivity": tp / (tp + fn) if tp + fn else None,
            "specificity": tn / (tn + fp) if tn + fp else None}


def _rho(S, y):
    return float(spearmanr(S, y).statistic)


def endpoints(S, failing, rank_auc, seeds, n_boot: int = 10000) -> dict:
    """H5 (exploratory, no pass mark): AUROC of S for failing runs with seed-cluster CI, Spearman(S, ranking AUC)
    as a descriptive extra, and the S >= 6 classifier."""
    S = np.asarray(S, dtype=float)
    failing = np.asarray(failing, dtype=bool)
    rank_auc = np.asarray(rank_auc, dtype=float)
    seeds = np.asarray(seeds)
    n_fail, n_ok = int(failing.sum()), int((~failing).sum())
    out = {"n_runs": len(S), "n_failing": n_fail, "n_not_failing": n_ok,
           "degenerate_class_balance": bool(min(n_fail, n_ok) < MIN_CLASS)}
    if n_fail and n_ok:
        out["auroc_failing"] = failing_auroc(S, failing)
        out["auroc_ci95"] = list(cluster_bootstrap_idx(
            seeds, lambda i: failing_auroc(S[i], failing[i]) if failing[i].any() and (~failing[i]).any() else np.nan,
            n_boot, 0))
    else:
        out["auroc_failing"], out["auroc_ci95"] = None, None
    if len(S) >= 3 and np.ptp(S) > 0 and np.ptp(rank_auc) > 0:
        out["spearman_S_rank_auc"] = _rho(S, rank_auc)
        out["spearman_ci95"] = list(cluster_bootstrap_idx(seeds, lambda i: _rho(S[i], rank_auc[i]), n_boot, 1))
    else:
        out["spearman_S_rank_auc"], out["spearman_ci95"] = None, None
    out["tran_condition_S_ge_6"] = threshold_classifier(S, failing)
    return out
