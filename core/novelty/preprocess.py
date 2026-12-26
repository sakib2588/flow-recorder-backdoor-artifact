"""Preprocessing arms for H4 (bounded-input baseline). Contract: `fit(x_raw) -> self`, `transform(x_raw) -> ndarray`.

P0 = ZScore (the published standardiser), P1 = RobustClipZScore, P2 = QuantileUniform.
Every object is fitted on the rows it is given and never refits in `transform`. Which rows to
fit on (poisoned training set for the model under attack, clean training set for the twin) is
the caller's decision, see PREREG H4.
"""
from __future__ import annotations

import numpy as np
from sklearn.preprocessing import QuantileTransformer, StandardScaler

from src.data import apply_standardiser, fit_standardiser

MAD_TO_SIGMA = 0.6745   # MAD / 0.6745 estimates sigma for normal data


class ZScore:
    """The published z-score: delegates to `src.data.fit_standardiser` / `apply_standardiser`."""

    def fit(self, x_raw):
        self.scaler_ = fit_standardiser(x_raw)
        return self

    def transform(self, x_raw) -> np.ndarray:
        return apply_standardiser(self.scaler_, x_raw)


class RobustClipZScore:
    """Per-feature clip to median +- k_mad * MAD / 0.6745, then z-score fitted on the CLIPPED data.

    Constant features (MAD = 0) are left unclipped: their bounds are -inf / +inf, because a zero-width
    interval would flatten any later movement of that feature to a single value and is not a
    robust-scale estimate. `bound_shift` reports how many features this affects.
    """

    def __init__(self, k_mad: float = 6.0):
        self.k_mad = float(k_mad)

    def fit(self, x_raw):
        x = np.asarray(x_raw, dtype=np.float64)
        med = np.median(x, axis=0)
        mad = np.median(np.abs(x - med), axis=0)
        self.median_, self.mad_ = med, mad
        half = self.k_mad * mad / MAD_TO_SIGMA
        const = mad == 0
        self.lo_ = np.where(const, -np.inf, med - half)
        self.hi_ = np.where(const, np.inf, med + half)
        clipped = np.clip(x, self.lo_, self.hi_)
        sc = StandardScaler().fit(clipped)
        self.mean_, self.scale_ = sc.mean_, sc.scale_
        return self

    def transform(self, x_raw) -> np.ndarray:
        x = np.clip(np.asarray(x_raw, dtype=np.float64), self.lo_, self.hi_)
        return (x - self.mean_) / self.scale_


class QuantileUniform:
    """sklearn QuantileTransformer to a uniform [0, 1] output; the fit subsample is fixed and seeded."""

    def __init__(self, n_quantiles: int = 1000, seed: int = 0, subsample: int = 100_000):
        self.n_quantiles, self.seed, self.subsample = int(n_quantiles), int(seed), int(subsample)

    def fit(self, x_raw):
        self.qt_ = QuantileTransformer(n_quantiles=self.n_quantiles, output_distribution="uniform",
                                       subsample=self.subsample, random_state=self.seed)
        self.qt_.fit(np.asarray(x_raw, dtype=np.float64))
        return self

    def transform(self, x_raw) -> np.ndarray:
        return self.qt_.transform(np.asarray(x_raw, dtype=np.float64))


def bound_shift(x_clean, x_poisoned, k_mad: float = 6.0) -> dict:
    """How far the fitted clip bounds move when poison is added (H4 check).

    Relative shift per feature = max(|hi' - hi|, |lo' - lo|) / (hi - lo), bounds from the clean fit
    (primed: from the poisoned fit). Features unbounded in the clean fit (constant) get shift 0;
    `n_newly_bounded` counts those that become bounded under poison.
    """
    a = RobustClipZScore(k_mad).fit(x_clean)
    b = RobustClipZScore(k_mad).fit(x_poisoned)
    finite = np.isfinite(a.lo_) & np.isfinite(b.lo_)
    width = np.where(finite, a.hi_ - a.lo_, 1.0)
    with np.errstate(invalid="ignore"):   # inf - inf on unbounded features, masked out by `finite`
        move = np.where(finite, np.maximum(np.abs(b.hi_ - a.hi_), np.abs(b.lo_ - a.lo_)), 0.0)
    rel = move / width
    return {
        "per_feature_rel_shift": rel,
        "max_rel_shift": float(rel.max()),
        "median_rel_shift": float(np.median(rel)),
        "share_features_moved": float(np.mean(rel > 0)),
        "n_newly_bounded": int((~np.isfinite(a.lo_) & np.isfinite(b.lo_)).sum()),
        "n_unbounded_clean": int((~np.isfinite(a.lo_)).sum()),
    }


def median_shift_mad(clean_fit: "RobustClipZScore", poisoned_fit: "RobustClipZScore") -> np.ndarray:
    """Per feature: |median(poisoned fit) - median(clean fit)| in units of the CLEAN MAD (H4 breaker).

    Features with clean MAD = 0 (constant, unclipped) get 0: the clip does not act on them.
    """
    mad = clean_fit.mad_
    shift = np.abs(poisoned_fit.median_ - clean_fit.median_)
    return np.where(mad > 0, shift / np.where(mad > 0, mad, 1.0), 0.0)
