"""Run store: one npz plus one json sidecar per run, and the budget metrics written into it.

Schema is in novelty/CONTRACT.md Section 2. Layout:
    <root>/<dataset>/<trigger_tag>/<preprocess>/n<n_frac>/s<seed>_k<n_p>_c<cost>.npz  (+ same name .json)
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

from src.detectors import poison_recall
from src.detectors.spectral import flag_by_mad_threshold, flag_by_scores

BUDGET_C = 1.5
MAD_Z = 3.0

REQUIRED_ARRAYS = ("is_poison", "score_spectral_r1", "score_spectral_r5", "score_spectre",
                   "act_poison", "act_clean_sub", "act_clean_mean", "act_clean_cov", "act_poison_mean")
OPTIONAL_ARRAYS = ("score_strip",)
REQUIRED_SCALARS = (
    "dataset", "seed", "rate", "k_poison", "n_p", "n_c", "n_train", "n_frac", "cost", "trigger_tag",
    "trigger", "preprocess", "epochs", "asr_poisoned", "asr_twin", "clean_acc_poisoned",
    "clean_acc_twin", "macro_f1_poisoned", "macro_f1_twin", "backdoor_component", "fixed_budget_c",
    "fixed_recall_r5", "fixed_fpr_r5", "auc_r5", "auc_r5_twin", "fixed_recall_r5_twin", "mad_flag_share_r5", "mad_recall_r5", "mad_fpr_r5", "determinism_ok",
    "code_sha", "wall_seconds")


def run_path(root, dataset, trigger_tag, preprocess, n_frac, seed, n_p, cost) -> Path:
    """Path of the npz for one run. n_frac is written with %g, so 1.0 gives n1 and 0.05 gives n0.05."""
    return (Path(root) / dataset / str(trigger_tag) / str(preprocess) / f"n{n_frac:g}"
            / f"s{int(seed)}_k{int(n_p)}_c{int(cost)}.npz")


def budget_metrics(scores, is_poison, c: float = BUDGET_C, mad_z: float = MAD_Z) -> dict:
    """Fixed-budget and MAD-rule metrics of one score vector over the target-class rows.

    The flag is `flag_by_scores(scores, n_p / n_target, c)`, the function every published number used.
    It takes k = ceil(c * ef * n) in float arithmetic, which can land one above ceil(c * n_p) when
    c * n_p is an exact integer (for example n_p = 10, n = 100 gives 16, not 15). `m` is what was
    flagged, `m_exact` is ceil(c * n_p); the identity R = m/n_p - FPR * n_c/n_p holds with `m`.
    FPR divides by n_c = n - n_p, never by n.
    """
    scores = np.asarray(scores, dtype=np.float64)
    is_poison = np.asarray(is_poison, dtype=bool)
    n = len(is_poison)
    n_p = int(is_poison.sum())
    n_c = n - n_p
    flag = flag_by_scores(scores, n_p / n, c)
    tp = int((flag & is_poison).sum())
    fp = int(flag.sum()) - tp
    mad_flag = flag_by_mad_threshold(scores, z_thresh=mad_z)
    mad_tp = int((mad_flag & is_poison).sum())
    mad_fp = int(mad_flag.sum()) - mad_tp
    has = n_p > 0
    return dict(
        n_p=n_p, n_c=n_c, m=int(flag.sum()), m_exact=int(math.ceil(c * n_p)),
        fixed_recall=(tp / n_p if has else None),
        fixed_fpr=(fp / n_c if n_c > 0 else None),
        auc=(float(roc_auc_score(is_poison, scores)) if has and n_c > 0 else None),
        mad_recall=(poison_recall(mad_flag, is_poison) if has else None),
        mad_fpr=(mad_fp / n_c if n_c > 0 else None))


def validate(arrays: dict, scalars: dict) -> None:
    miss = [k for k in REQUIRED_ARRAYS if k not in arrays] + [k for k in REQUIRED_SCALARS if k not in scalars]
    if miss:
        raise ValueError(f"run store record is missing {miss}")
    n_t = len(arrays["is_poison"])
    for k in ("score_spectral_r1", "score_spectral_r5", "score_spectre", "score_strip", "score_spectral_r1_twin",
              "score_spectral_r5_twin", "score_spectre_twin"):
        if k in arrays and arrays[k].shape != (n_t,):
            raise ValueError(f"{k} has shape {arrays[k].shape}, expected ({n_t},)")
    n_p = int(np.sum(arrays["is_poison"]))
    if n_p != scalars["n_p"] or n_t - n_p != scalars["n_c"]:
        raise ValueError("n_p / n_c in the sidecar disagree with is_poison")
    if arrays["act_poison"].shape[0] != n_p:
        raise ValueError("act_poison must have n_p rows")


def _plain(o):
    if isinstance(o, dict):
        return {str(k): _plain(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_plain(v) for v in o]
    if isinstance(o, np.ndarray):
        return _plain(o.tolist())
    if isinstance(o, np.generic):
        return _plain(o.item())
    if isinstance(o, float) and not math.isfinite(o):
        return None
    return o


def write_run(path, arrays: dict, scalars: dict) -> Path:
    """Write npz then sidecar json, each through a temp name, so a crash never leaves half a run."""
    validate(arrays, scalars)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.stem + ".tmp.npz")
    np.savez_compressed(tmp, **arrays)
    side = path.with_suffix(".json")
    side_tmp = path.with_name(path.stem + ".tmp.json")
    side_tmp.write_text(json.dumps(_plain(scalars), indent=1, allow_nan=False))
    side_tmp.replace(side)
    tmp.replace(path)          # the npz lands last: its existence means the run is complete
    return path


def read_run(path) -> tuple[dict, dict]:
    path = Path(path)
    with np.load(path) as z:
        arrays = {k: z[k] for k in z.files}
    return arrays, json.loads(path.with_suffix(".json").read_text())


def list_runs(root, dataset: str | None = None) -> list[Path]:
    base = Path(root) / dataset if dataset else Path(root)
    return sorted(p for p in base.rglob("s*_k*_c*.npz") if ".tmp" not in p.name)
