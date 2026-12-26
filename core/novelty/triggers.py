"""Setup container and trigger helpers for the twin harness (pure functions, no model training).

A trigger is a plain dict (JSON-able, raw values): indices, values, feature_names, project, tag.
`stamp` writes the values into the columns of RAW rows and then runs the dataset's projection.
For CTU this is exactly `src.trigger.apply_trigger`; for UNSW exactly `apply_secondary_trigger`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

import numpy as np

from src.trigger import build_trigger, raw_trigger_stats


@dataclass
class Setup:
    """One dataset with train-only fitted objects. `project` maps raw rows to the feasible set."""
    name: str
    x_tr_raw: np.ndarray
    y_tr: np.ndarray
    x_te_raw: np.ndarray
    y_te: np.ndarray
    features: list
    constraints: object
    bounds: tuple
    scaler: object
    project: Callable[[np.ndarray], np.ndarray]
    n_frac: float = 1.0
    subset_seed: Optional[int] = None
    subset_key: str = "full"          # identifies the training rows, part of the twin cache key
    extra: dict = field(default_factory=dict)


def custom_trigger(S: Setup, features, values_raw, tag: str, project: bool = True) -> dict:
    """Trigger from explicit feature indices and raw values."""
    idx = [int(i) for i in features]
    vals = [float(v) for v in values_raw]
    if len(idx) != len(vals) or len(set(idx)) != len(idx):
        raise ValueError("features and values must have equal length and no repeated feature")
    return dict(indices=idx, values=vals, feature_names=[str(S.features[i]) for i in idx],
                project=bool(project), tag=str(tag))


def stamp(S: Setup, x_raw: np.ndarray, trigger: dict) -> np.ndarray:
    """Stamp a trigger into RAW rows (copy), then project onto the feasible set."""
    x = np.array(x_raw, dtype=np.float64, copy=True)
    if x.ndim == 1:
        x = x[None, :]
    for i, v in zip(trigger["indices"], trigger["values"]):
        x[:, i] = v
    if trigger.get("project", True):
        x = np.asarray(S.project(x), dtype=np.float64)
    return x


def stamp_scaled(S: Setup, x_raw: np.ndarray, trigger: dict, lam: float) -> np.ndarray:
    """Stamp path (orchestrator, 19 Dec 2026): each stamped feature moves a fraction `lam` of the way from the
    row's own value to the trigger value (lam = 1 is `stamp`), then the same projection. Forward passes only."""
    if float(lam) == 1.0:
        return stamp(S, x_raw, trigger)
    x = np.array(x_raw, dtype=np.float64, copy=True)
    if x.ndim == 1:
        x = x[None, :]
    for i, v in zip(trigger["indices"], trigger["values"]):
        x[:, i] = x[:, i] + float(lam) * (float(v) - x[:, i])
    if trigger.get("project", True):
        x = np.asarray(S.project(x), dtype=np.float64)
    return x


def ctu_trigger_from_ranking(S: Setup, ranking, cost: int) -> dict:
    """The committed CTU recipe: top-`cost` equality-free SHAP-ranked features at mean + 6 SD."""
    stats = raw_trigger_stats(S.x_tr_raw, S.constraints)
    realiz, _ = build_trigger(ranking, cost, S.x_tr_raw, S.constraints, S.features, S.bounds, stats=stats)
    return dict(indices=[int(i) for i in realiz["indices"]], values=[float(v) for v in realiz["values"]],
                feature_names=[str(S.features[i]) for i in realiz["indices"]], project=True,
                tag=f"pub{cost}")


def unsw_trigger_from_cache(S: Setup, cached: dict, cost: int) -> dict:
    """Rebuild a committed UNSW trigger from `results/secondary_poison_sweep.json` per_cell[*].trigger."""
    where = {str(n): i for i, n in enumerate(S.features)}
    missing = [n for n in cached["feature_names"] if n not in where]
    if missing:
        raise ValueError(f"cached trigger features absent from the loaded feature contract: {missing}")
    return dict(indices=[where[str(n)] for n in cached["feature_names"]],
                values=[float(v) for v in cached["requested_values"]],
                feature_names=[str(n) for n in cached["feature_names"]], project=True,
                tag=f"pub{cost}")


def unsw_trigger_from_ranking(S: Setup, ranking, cost: int, eligible) -> dict:
    """The committed UNSW recipe for seeds without a cached trigger (the extra seeds)."""
    from src.trigger import build_secondary_trigger
    t = build_secondary_trigger(ranking, cost, S.x_tr_raw, S.features, S.bounds, S.project, eligible,
                                n_sigma=6.0)
    return dict(indices=[int(i) for i in t["indices"]], values=[float(v) for v in t["values"]],
                feature_names=[str(n) for n in t["feature_names"]], project=True, tag=f"pub{cost}")
