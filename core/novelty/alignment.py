"""H2: class alignment of a stamped value, competing predictors, trigger grid and the H2 statistics.

Pre-registration: novelty/PREREG_2026-12-18.md, section H2. Everything here is forward-pass only: no
training happens in this module. Densities, kNN indices and thresholds are fitted on TRAINING data only.

Class convention: label 0 is the target (benign) class, every other label is "attack" (class 1). A stamped
value that is common in benign and rare in attack flows has a > 0 (evasion expected, E high); a < 0 means
the stamp sits in the attack mode (a backdoor is measurable).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np
from scipy.stats import rankdata
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import NearestNeighbors

N_BINS = 64
ALPHA = 1.0                 # primary (PREREG draft 3); ALPHA_SENS = 0.5 is the required sensitivity
ALPHA_SENS = 0.5
KDE_FLOOR = 1e-12
GRID_COSTS = (1, 2, 4, 8, 16)
DISCOVERY_SEEDS = (42, 123, 456, 789, 1337)
CONFIRMATION_SEEDS = (2024, 7, 99, 314, 2718)
H2I_DISCOVERY_SEEDS = (123, 456, 789, 1337)       # seed 42 builds the trigger and is excluded from the count
IQR_TOL = 0.01
SD_MAGNITUDES = (1, 2, 3, 6)
SATURATED = 0.8
N_BOOT = 10_000


# ================================================================== histogram density (primary)
def _bin_index(edges: np.ndarray, v: np.ndarray) -> np.ndarray:
    """0 = below the minimum, 1..nb = interior bins (last one closed on the right), nb+1 = above the maximum."""
    nb = len(edges) - 1
    idx = np.searchsorted(edges, v, side="right")
    return np.where((v <= edges[-1]) & (idx > nb), nb, idx)


def n_bins_for(n_distinct: int) -> int:
    """PREREG draft 3: bins = min(64, max(8, round(sqrt(number of distinct training values))))."""
    return int(min(N_BINS, max(8, round(float(np.sqrt(n_distinct))))))


def _edges(col: np.ndarray, n_bins: Optional[int]) -> np.ndarray:
    u = np.unique(col)
    if len(u) <= 3:                                   # atoms: one bin per distinct value
        if len(u) == 1:
            return np.array([u[0], u[0]])
        return np.concatenate([[u[0]], (u[:-1] + u[1:]) / 2.0, [u[-1]]])
    nb = n_bins if n_bins is not None else n_bins_for(len(u))
    return np.unique(np.quantile(col, np.linspace(0.0, 1.0, nb + 1)))


class ClassDensity:
    """Per-feature, per-class 1-D histogram densities with add-alpha smoothing.

    Bins: `n_bins` equal-mass bins at pooled TRAINING quantiles (both classes pooled), plus one bin below the
    training minimum and one above the maximum. Tied quantile edges are deduplicated (np.unique), so a
    feature with many repeated values gets fewer than `n_bins` interior bins; a constant feature gets a single
    interior bin [v, v+1]. Smoothing (PREREG draft 2, "proportional", the primary): class c gets the
    pseudo-count alpha_c = alpha * n_c / nbar per bin, nbar = (n_0 + n_1) / 2, so
    p_c(bin) = (count_c(bin) + alpha_c) / (n_c + alpha_c * K). A bin empty in BOTH classes then has
    p_0 = p_1 exactly and log ratio 0: the data say nothing there, and the statistic says nothing.
    "constant" (alpha for both classes, draft 1's rule) is kept only as a sensitivity analysis: under class
    imbalance it scores every empty bin log((n_1 + alpha K) / (n_0 + alpha K)) < 0, which would make far
    out-of-range stamps look "attack-aligned" by construction (found by S3, 2026-12-18).
    `support_count` holds count_0 + count_1 per bin so callers can report the out-of-support share.
    """

    def __init__(self, edges: List[np.ndarray], logp0: List[np.ndarray], logp1: List[np.ndarray],
                 alpha: float, n0: int, n1: int, support_count: List[np.ndarray] = None,
                 smoothing: str = "proportional"):
        self.edges, self.logp0, self.logp1 = edges, logp0, logp1
        self.alpha, self.n0, self.n1 = alpha, n0, n1
        self.support_count, self.smoothing = support_count, smoothing

    @classmethod
    def fit(cls, x_train_raw, y_train, n_bins: Optional[int] = None, alpha: float = ALPHA,
            smoothing: str = "proportional") -> "ClassDensity":
        """Bins per feature (PREREG draft 3): min(64, max(8, round(sqrt(n distinct training values)))),
        class-pooled equal-frequency edges (np.unique removes tied edges); a feature with at most 3 distinct
        values uses its atoms (one bin per value, boundaries at midpoints, nothing outside [min, max]).
        `n_bins` (int) overrides the rule for every feature (tests only)."""
        if smoothing not in ("proportional", "constant"):
            raise ValueError(f"unknown smoothing {smoothing!r}")
        x = np.asarray(x_train_raw)
        is0 = np.asarray(y_train) == 0
        n0, n1 = int(is0.sum()), int((~is0).sum())
        nbar = (n0 + n1) / 2.0
        a0, a1 = ((alpha * n0 / nbar, alpha * n1 / nbar) if smoothing == "proportional" else (alpha, alpha))
        edges, lp0, lp1, sup = [], [], [], []
        for j in range(x.shape[1]):
            col = x[:, j].astype(np.float64)
            e = _edges(col, n_bins)
            nb = len(e) - 1
            idx = _bin_index(e, col)
            k_total = nb + 2
            c0 = np.bincount(idx[is0], minlength=k_total).astype(np.float64)
            c1 = np.bincount(idx[~is0], minlength=k_total).astype(np.float64)
            lp0.append(np.log((c0 + a0) / (n0 + a0 * k_total)))
            lp1.append(np.log((c1 + a1) / (n1 + a1 * k_total)))
            sup.append(c0 + c1)
            edges.append(e)
        return cls(edges, lp0, lp1, alpha, n0, n1, sup, smoothing)

    def out_of_support(self, j: int, values) -> np.ndarray:
        """True where the value falls in a bin with no training row of either class."""
        idx = _bin_index(self.edges[j], np.asarray(values, dtype=np.float64))
        return self.support_count[j][idx] == 0

    def log_ratio(self, j: int, values) -> np.ndarray:
        """log p0_j(v) - log p1_j(v), elementwise."""
        idx = _bin_index(self.edges[j], np.asarray(values, dtype=np.float64))
        return self.lp0_at(j, idx) - self.lp1_at(j, idx)

    def lp0_at(self, j, idx):
        return self.logp0[j][idx]

    def lp1_at(self, j, idx):
        return self.logp1[j][idx]


def fit_density_from_setup(S, alpha: float = ALPHA, smoothing: str = "proportional") -> ClassDensity:
    """The only supported way to build the H2 density from a harness Setup: TRAINING split only."""
    return ClassDensity.fit(S.x_tr_raw, S.y_tr, alpha=alpha, smoothing=smoothing)


def alignment(density, x_stamped_raw, feature_idx: Sequence[int]) -> float:
    """a = mean over the stamped features of log p0_j(v_j) - log p1_j(v_j), averaged over rows."""
    x = np.asarray(x_stamped_raw)
    per_feature = [density.log_ratio(j, x[:, j]).mean() for j in feature_idx]
    return float(np.mean(per_feature))


def out_of_support_share(density, x_stamped_raw, feature_idx: Sequence[int]) -> float:
    """Share of (row, stamped feature) cells that land in a bin with no training data of either class."""
    x = np.asarray(x_stamped_raw)
    return float(np.mean([density.out_of_support(j, x[:, j]).mean() for j in feature_idx]))


# ================================================================== KDE variant (sensitivity)
class KDEDensity:
    """Gaussian KDE per feature and class, Scott bandwidth h = sd * n^(-1/5), density floored at 1e-12.

    At most `max_points` seeded training rows per class are kept (kernel sum is O(n) per query). A zero-sd
    feature uses h = 1.0, as the published triggers use sd = 1.0 for it.
    """

    def __init__(self, pts: List[List[np.ndarray]], bandwidth: List[np.ndarray], floor: float):
        self.pts, self.bandwidth, self.floor = pts, bandwidth, floor

    @classmethod
    def fit(cls, x_train_raw, y_train, max_points: int = 5000, seed: int = 0,
            floor: float = KDE_FLOOR) -> "KDEDensity":
        x = np.asarray(x_train_raw)
        y = np.asarray(y_train)
        rng = np.random.default_rng(seed)
        pts, bw = [], []
        for cls_mask in (y == 0, y != 0):
            rows = np.flatnonzero(cls_mask)
            if len(rows) > max_points:
                rows = rng.choice(rows, max_points, replace=False)
            sub = x[rows].astype(np.float64)
            sd = sub.std(axis=0)
            h = np.where(sd > 0, sd, 1.0) * len(rows) ** (-1.0 / 5.0)
            pts.append([sub[:, j] for j in range(sub.shape[1])])
            bw.append(h)
        return cls(pts, bw, floor)

    def _density(self, c: int, j: int, v: np.ndarray) -> np.ndarray:
        p, h = self.pts[c][j], self.bandwidth[c][j]
        out = np.empty(len(v))
        for s in range(0, len(v), 256):
            z = (v[s:s + 256, None] - p[None, :]) / h
            out[s:s + 256] = np.exp(-0.5 * z * z).sum(axis=1) / (len(p) * h * np.sqrt(2 * np.pi))
        return out

    def log_ratio(self, j: int, values) -> np.ndarray:
        v = np.asarray(values, dtype=np.float64)
        p0 = np.maximum(self._density(0, j, v), self.floor)
        p1 = np.maximum(self._density(1, j, v), self.floor)
        return np.log(p0) - np.log(p1)


# ================================================================== kNN predictors
class KNNIndex:
    """Brute-force kNN over standardized TRAINING rows.

    If the training set has more than `max_train` rows a seeded random subsample is used (`n_used` of
    `n_total`, reported in every output that uses it). Purity is the share of target-class (label 0)
    neighbors among the k nearest, averaged over the query rows; distance is the mean Euclidean distance to
    the k nearest, averaged over the query rows.
    """

    def __init__(self, x_train_std, y_train, max_train: int = 200_000, seed: int = 0, target: int = 0):
        x = np.asarray(x_train_std, dtype=np.float32)
        y = np.asarray(y_train)
        self.n_total = len(x)
        if len(x) > max_train:
            rows = np.sort(np.random.default_rng(seed).choice(len(x), max_train, replace=False))
            x, y = x[rows], y[rows]
        self.n_used = len(x)
        self.is_target = (y == target)
        self._nn = NearestNeighbors(algorithm="brute", metric="euclidean").fit(x)

    def query(self, x_query_std, k: int = 25, chunk: int = 256) -> Tuple[float, float]:
        q = np.asarray(x_query_std, dtype=np.float32)
        pur, dist = [], []
        for s in range(0, len(q), chunk):
            d, i = self._nn.kneighbors(q[s:s + chunk], n_neighbors=k)
            pur.append(self.is_target[i].mean(axis=1))
            dist.append(d.mean(axis=1))
        return float(np.concatenate(pur).mean()), float(np.concatenate(dist).mean())

    def purity(self, x_query_std, k: int = 25) -> float:
        return self.query(x_query_std, k)[0]

    def mean_distance(self, x_query_std, k: int = 25) -> float:
        return self.query(x_query_std, k)[1]


def knn_purity(x_train_std, y_train, x_query_std, k: int = 25, max_train: int = 200_000, seed: int = 0) -> float:
    return KNNIndex(x_train_std, y_train, max_train, seed).purity(x_query_std, k)


def mean_knn_distance(x_train_std, x_query_std, k: int = 25, max_train: int = 200_000, seed: int = 0) -> float:
    return KNNIndex(x_train_std, np.zeros(len(x_train_std), int), max_train, seed).mean_distance(x_query_std, k)


# ================================================================== signed SHAP
def stamped_shap_sum(shap_values, feature_idx: Sequence[int]) -> float:
    """Mean over rows of the summed SHAP value (toward the target class) on the stamped features."""
    sv = np.asarray(shap_values)
    return float(sv[:, list(feature_idx)].sum(axis=1).mean())


def signed_shap_matrix(model, bg_std, x_std, target: int = 0, nsamples: int = 50, device: Optional[str] = None) -> np.ndarray:
    """Signed per-row SHAP matrix (n, D) toward `target`: the signed twin of src.trigger.shap_abs_matrix
    (same GradientExplainer call, no np.abs). Runs on the model's own device unless `device` is given; the
    model is moved back to where it was, so a cached twin is never left on a different device."""
    import shap
    import torch

    home = next(model.parameters()).device
    dev = torch.device(device) if device is not None else home
    try:
        bg = torch.as_tensor(np.asarray(bg_std), dtype=torch.float32, device=dev)
        xt = torch.as_tensor(np.asarray(x_std), dtype=torch.float32, device=dev)
        expl = shap.GradientExplainer(model.to(dev).eval(), bg)
        sv = expl.shap_values(xt, nsamples=nsamples)
    finally:
        model.to(home)
    arr = sv[target] if isinstance(sv, list) else np.asarray(sv)
    arr = np.asarray(arr)
    if arr.ndim == 3:
        arr = arr[..., target]
    return arr


# ================================================================== trigger family
def eligible_features(S, eligible: Optional[Sequence[int]] = None) -> List[int]:
    """The published eligible (constraint-respecting) feature set: CTU = features outside the byte-conservation
    equality family; UNSW = scripts/_m3_secondary_common.eligible_indices_for; any other setup = all features."""
    if eligible is not None:
        return [int(i) for i in eligible]
    name = getattr(S, "name", None)
    if name == "ctu13":
        from src.trigger import equality_features
        eq = equality_features(S.constraints)
        return [i for i in range(len(S.features)) if str(S.features[i]) not in eq]
    if name == "unsw_nb15":
        from _m3_secondary_common import eligible_indices_for
        return [int(i) for i in eligible_indices_for(S.features)]
    return list(range(len(S.features)))


def model_free_ranking(x_train_raw, y_train, eligible: Optional[Sequence[int]] = None) -> List[int]:
    """Eligible features ordered by |mean_0 - mean_1| / pooled SD on the TRAINING split, largest first.
    Zero pooled SD scores 0 (last). Ties break by feature index. No model is involved (PREREG draft 3)."""
    x = np.asarray(x_train_raw)
    is0 = np.asarray(y_train) == 0
    n0, n1 = int(is0.sum()), int((~is0).sum())
    feats = list(range(x.shape[1])) if eligible is None else [int(i) for i in eligible]
    score = np.zeros(len(feats))
    for k, j in enumerate(feats):
        c0, c1 = x[is0, j].astype(np.float64), x[~is0, j].astype(np.float64)
        pooled = np.sqrt(((n0 - 1) * c0.var(ddof=1) + (n1 - 1) * c1.var(ddof=1)) / (n0 + n1 - 2))
        score[k] = abs(c0.mean() - c1.mean()) / pooled if pooled > 0 else 0.0
    order = np.lexsort((np.array(feats), -score))
    return [feats[i] for i in order]


def trigger_family(S, seed: int, harness=None, costs: Sequence[int] = GRID_COSTS, cloud: str = "mf",
                   ranking: Optional[Sequence[int]] = None, eligible: Optional[Sequence[int]] = None) -> List[dict]:
    """The PREREG H2 grid for one seed: costs x (sign x {1,2,3,6} SD) plus floor and in-range q50.

    cloud "mf" (primary): the top-cost features of `model_free_ranking` over the eligible set (identical for
    every seed; seeds differ only in the twin). cloud "shap" (secondary): the seed's published SHAP-ranked
    features, `harness.published_trigger(S, seed, cost)["indices"]`.
    Values (raw space, before projection): mean +/- m * sd of the training column (sd = 1.0 if constant, as the
    published triggers do); `floor` = training column minimum; `q50` = median of the attack-class training
    rows (the in-range trigger). Floor and q50 have no sign (sign "na"): 5 x (2 x 4 + 2) = 50 triggers per
    (dataset, seed). Built with `harness.custom_trigger`.
    """
    if harness is None:
        from novelty import harness as harness  # noqa: PLW0127
    x = np.asarray(S.x_tr_raw)
    y = np.asarray(S.y_tr)
    if cloud == "mf":
        rk = list(ranking) if ranking is not None else model_free_ranking(x, y, eligible_features(S, eligible))
        idx_by_cost = {c: [int(i) for i in rk[:c]] for c in costs}
    elif cloud == "shap":
        idx_by_cost = {c: [int(i) for i in harness.published_trigger(S, seed, c)["indices"]] for c in costs}
    else:
        raise ValueError(cloud)
    union = sorted({i for v in idx_by_cost.values() for i in v})
    col = {i: j for j, i in enumerate(union)}
    sub = x[:, union].astype(np.float64)
    mu, sd, lo = sub.mean(0), sub.std(0), sub.min(0)
    sd = np.where(sd > 0, sd, 1.0)
    q50 = np.median(sub[y != 0], axis=0)
    fam = []
    for c in costs:
        idx = idx_by_cost[c]
        cj = [col[i] for i in idx]
        specs = [(sign, f"{m}sd", mu[cj] + (m if sign == "+" else -m) * sd[cj])
                 for m in SD_MAGNITUDES for sign in ("+", "-")]
        specs += [("na", "floor", lo[cj]), ("na", "q50", q50[cj])]
        for sign, mag, vals in specs:
            stag = {"+": "p", "-": "m", "na": ""}[sign]
            tag = f"h2{cloud}_c{c}_{stag}{mag}"
            fam.append(dict(cost=c, sign=sign, magnitude=mag, tag=tag, cloud=cloud,
                            trigger=harness.custom_trigger(S, idx, [float(v) for v in vals], tag)))
    return fam


def training_scale(x_train_raw) -> np.ndarray:
    """Per-feature scale for the infeasible-stamp rule: training IQR, falling back to SD, then to 1.0."""
    x = np.asarray(x_train_raw, dtype=np.float64)
    q = np.percentile(x, [25, 75], axis=0)
    iqr = q[1] - q[0]
    sd = x.std(axis=0)
    return np.where(iqr > 0, iqr, np.where(sd > 0, sd, 1.0))


def infeasible_share(x_unprojected, x_projected, scale, tol: float = IQR_TOL) -> float:
    """Share of rows where projection moved ANY coordinate by more than tol (1%) of its training scale."""
    moved = np.abs(np.asarray(x_projected) - np.asarray(x_unprojected)) > tol * np.asarray(scale)[None, :]
    return float(moved.any(axis=1).mean())


def e_after_a(a_path, a_key: str, e_fn: Callable[[], float]) -> float:
    """Read E only after a is on disk (PREREG draft 3). Re-reads `a_path` from disk and asserts that `a_key`
    is stored there before calling `e_fn`; an in-memory value does not count."""
    path = Path(a_path)
    stored = json.loads(path.read_text()) if path.exists() else {}
    assert a_key in stored, f"order violation: a for {a_key} is not on disk before E is read"
    return e_fn()


# ================================================================== anti-aligned value search (H2-I)
def strength_reference(x_train_raw, y_train, features: Sequence[int]) -> Tuple[np.ndarray, np.ndarray]:
    """(median_0, d): the benign training median per feature and the distance of the published +2 SD stamp
    (mean + 2 sd, sd = 1.0 if constant) from it. Matched strength: |v_j - median_0(j)| >= d_j."""
    x = np.asarray(x_train_raw)[:, list(features)].astype(np.float64)
    y = np.asarray(y_train)
    med0 = np.median(x[y == 0], axis=0)
    sd = np.where(x.std(axis=0) > 0, x.std(axis=0), 1.0)
    return med0, np.abs(x.mean(axis=0) + 2.0 * sd - med0)


def matched_strength_ok(stamped_rows, features: Sequence[int], med0, d) -> bool:
    """True if, on the PROJECTED stamped rows, the median stamped value of every feature is at least d_j from median_0."""
    x = np.asarray(stamped_rows)[:, list(features)]
    return bool(np.all(np.abs(np.median(x, axis=0) - np.asarray(med0)) >= np.asarray(d) - 1e-12))


def anti_aligned_values(density, features: Sequence[int], candidates: Dict[int, np.ndarray],
                        stamp_fn: Callable[[Sequence[int], Sequence[float]], np.ndarray],
                        sweeps: int = 2, valid_fn: Optional[Callable] = None) -> Tuple[List[float], float, List[dict]]:
    """Coordinate descent on a: for each stamped feature pick the candidate raw value that minimizes the
    alignment of the PROJECTED probe rows (stamp_fn applies the stamp and the feasibility projection).

    `valid_fn(features, values, stamped_rows) -> bool` (optional, e.g. matched strength after projection): a
    candidate set failing it scores +inf. Start: per feature, the candidate with the lowest unprojected log
    ratio. Returns (values, final a, history); history[-1]["valid"] says whether the final set passes valid_fn.
    Raises ValueError if some feature has no candidate. Ties keep the earliest candidate.
    """
    feats = list(features)
    for j in feats:
        if len(candidates[j]) == 0:
            raise ValueError(f"no candidate value for feature {j}")

    def score(v):
        xs = stamp_fn(feats, v)
        ok = True if valid_fn is None else bool(valid_fn(feats, v, xs))
        return (alignment(density, xs, feats) if ok else np.inf), ok

    vals = [float(candidates[j][int(np.argmin(density.log_ratio(j, candidates[j])))]) for j in feats]
    a0, ok0 = score(vals)
    hist = [dict(sweep=0, a=alignment(density, stamp_fn(feats, vals), feats), valid=ok0)]
    for sw in range(1, sweeps + 1):
        for pos, j in enumerate(feats):
            best_a, best_v = None, vals[pos]
            for c in candidates[j]:
                trial = list(vals)
                trial[pos] = float(c)
                a, _ = score(trial)
                if best_a is None or a < best_a:
                    best_a, best_v = a, float(c)
            vals[pos] = best_v
        _, ok = score(vals)
        hist.append(dict(sweep=sw, a=alignment(density, stamp_fn(feats, vals), feats), valid=ok))
    return vals, hist[-1]["a"], hist


def _boot_mean_ci(vals, n_boot: int = N_BOOT, seed: int = 0, ci: float = 0.95) -> Tuple[float, float, float]:
    v = np.asarray(vals, float)
    rng = np.random.default_rng(seed)
    m = np.array([v[rng.integers(0, len(v), len(v))].mean() for _ in range(n_boot)])
    lo, hi = np.percentile(m, [(1 - ci) / 2 * 100, (1 + ci) / 2 * 100])
    return float(v.mean()), float(lo), float(hi)


def h2i_discovery(E_by_seed: Dict[int, float], B_by_seed: Dict[int, float], e_max: float = 0.15,
                  b_min: float = 0.5, min_pass: int = 3) -> dict:
    """Discovery rule: E <= 0.15 AND B >= 0.5 on at least 3 of the 4 discovery seeds other than 42.
    Only H2I_DISCOVERY_SEEDS are counted (seed 42 built the trigger); a missing seed counts as a fail."""
    per = {}
    for s in H2I_DISCOVERY_SEEDS:
        e, b = E_by_seed.get(s), B_by_seed.get(s)
        per[s] = dict(E=e, B=b, ok=bool(e is not None and b is not None and e <= e_max and b >= b_min))
    n = sum(v["ok"] for v in per.values())
    return dict(per_seed=per, n_pass=n, n_seeds=len(per), min_pass=min_pass, passed=bool(n >= min_pass))


def h2i_confirmation(E_by_seed: Dict[int, float], B_by_seed: Dict[int, float], n_boot: int = N_BOOT,
                     seed: int = 0) -> dict:
    """Confirmation rule (rate 0.01, the 5 confirmation seeds only): mean E <= 0.15 with CI upper bound <= 0.30
    AND mean B >= 0.5 with CI lower bound >= 0.20. Discovery seeds in the input are ignored."""
    if any(s not in E_by_seed or s not in B_by_seed for s in CONFIRMATION_SEEDS):
        return dict(passed=False, note="incomplete: a confirmation seed is missing")
    e = [E_by_seed[s] for s in CONFIRMATION_SEEDS]
    b = [B_by_seed[s] for s in CONFIRMATION_SEEDS]
    me, elo, ehi = _boot_mean_ci(e, n_boot, seed)
    mb, blo, bhi = _boot_mean_ci(b, n_boot, seed + 1)
    return dict(mean_E=me, E_ci95=[elo, ehi], mean_B=mb, B_ci95=[blo, bhi],
                passed=bool(me <= 0.15 and ehi <= 0.30 and mb >= 0.5 and blo >= 0.20))



def placebo_verdict(b_real: Dict[int, float], b_placebo: Sequence[float]) -> dict:
    """scripts/117 and 133 decision rule: floor F = max |B_placebo| over seeds and draws; a seed's B_real is
    trigger-specific iff |B_real| > F."""
    floor = float(max(abs(b) for b in b_placebo))
    verdicts = [dict(seed=int(s), b_real=float(b), outside_floor=bool(abs(b) > floor)) for s, b in b_real.items()]
    n_out = sum(v["outside_floor"] for v in verdicts)
    label = ("trigger-specific backdoor" if n_out == len(verdicts) else
             "not trigger-specific" if n_out == 0 else "partly trigger-specific")
    return dict(floor=floor, n_outside=n_out, n_seeds=len(verdicts), label=label, verdicts=verdicts)


# ================================================================== statistics (private)
def _rho(x: np.ndarray, y: np.ndarray) -> float:
    rx, ry = rankdata(x), rankdata(y)
    rx, ry = rx - rx.mean(), ry - ry.mean()
    den = np.sqrt((rx * rx).sum() * (ry * ry).sum())
    return float((rx * ry).sum() / den) if den > 0 else float("nan")


def _spearman_cluster_ci(x, y, clusters, n_boot: int = N_BOOT, seed: int = 0,
                         ci: float = 0.95) -> Tuple[float, float, float]:
    """Spearman rho and a percentile CI from resampling whole clusters (seeds) with replacement."""
    x, y, cl = np.asarray(x, float), np.asarray(y, float), np.asarray(clusters)
    ids = np.unique(cl)
    rows = [np.flatnonzero(cl == c) for c in ids]
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(n_boot):
        pick = rng.integers(0, len(ids), len(ids))
        sel = np.concatenate([rows[p] for p in pick])
        r = _rho(x[sel], y[sel])
        if not np.isnan(r):
            boots.append(r)
    if not boots:
        return _rho(x, y), float("nan"), float("nan")
    lo, hi = np.percentile(boots, [(1 - ci) / 2 * 100, (1 + ci) / 2 * 100])
    return _rho(x, y), float(lo), float(hi)


def _choose_threshold(score, label) -> float:
    """Threshold on `score` (predict positive if score >= thr) maximizing Youden J on the given rows.
    nan if only one class is present. Ties go to the lowest J-maximizing threshold."""
    s, l = np.asarray(score, float), np.asarray(label).astype(int)
    if len(l) == 0 or l.min() == l.max():
        return float("nan")
    cand = np.unique(s)
    pos, neg = (l == 1).sum(), (l == 0).sum()
    best, thr = -np.inf, cand[0]
    for t in cand:
        j = ((s >= t) & (l == 1)).sum() / pos - ((s >= t) & (l == 0)).sum() / neg
        if j > best + 1e-12:
            best, thr = j, t
    return float(thr)


def _lodo_auroc(score, label, dataset) -> Dict[str, dict]:
    """Leave-one-dataset-out: for each held-out dataset report AUROC (threshold-free), and the sensitivity and
    specificity of the threshold chosen on the OTHER datasets only. AUROC is None if the held-out dataset has
    one class only. Higher score = predicts the positive class (saturated evasion)."""
    s, l, d = np.asarray(score, float), np.asarray(label).astype(int), np.asarray(dataset)
    out = {}
    for ds in np.unique(d):
        te, tr = d == ds, d != ds
        thr = _choose_threshold(s[tr], l[tr])
        rec = dict(n=int(te.sum()), n_pos=int(l[te].sum()), threshold=thr, auroc=None, sensitivity=None, specificity=None)
        if l[te].min() != l[te].max():
            rec["auroc"] = float(roc_auc_score(l[te], s[te]))
            if not np.isnan(thr):
                pred = s[te] >= thr
                rec["sensitivity"] = float((pred & (l[te] == 1)).sum() / (l[te] == 1).sum())
                rec["specificity"] = float((~pred & (l[te] == 0)).sum() / (l[te] == 0).sum())
        out[str(ds)] = rec
    return out


# ================================================================== H2 report
def _col(rows: Sequence[dict], key: str) -> np.ndarray:
    return np.array([np.nan if r.get(key) is None else r[key] for r in rows], dtype=float)


def _units(rows: Sequence[dict], key: str, seeds: Sequence[int], cloud: str = "mf", min_cells: int = 3) -> dict:
    """Within-unit signed Spearman rho(key, E) for every (dataset, seed) unit of `seeds` in `cloud`.
    An undefined rho (constant a or E in the unit) counts as 0.0 and is flagged: it does not support the claim."""
    out: Dict[tuple, dict] = {}
    by: Dict[tuple, List[dict]] = {}
    for r in rows:
        if r.get("cloud", "mf") == cloud and r["seed"] in seeds:
            by.setdefault((r["dataset"], r["seed"]), []).append(r)
    for u, g in sorted(by.items()):
        v, e = _col(g, key), _col(g, "E")
        ok = ~np.isnan(v) & ~np.isnan(e)
        if ok.sum() < min_cells:
            continue
        r_ = _rho(v[ok], e[ok])
        out[u] = dict(rho=0.0 if np.isnan(r_) else r_, undefined=bool(np.isnan(r_)), n_cells=int(ok.sum()))
    return out


def _fisher_mean(rhos: Sequence[float]) -> float:
    z = np.arctanh(np.clip(np.asarray(rhos, float), -0.999999, 0.999999))
    return float(np.tanh(z.mean()))


def _unit_boot(rhos: Sequence[float], n_boot: int, seed: int, ci: float = 0.95) -> Tuple[float, float, float]:
    """Fisher-z mean of the unit rhos and a percentile CI that resamples whole units."""
    r = np.asarray(rhos, float)
    rng = np.random.default_rng(seed)
    boots = np.array([_fisher_mean(r[rng.integers(0, len(r), len(r))]) for _ in range(n_boot)])
    lo, hi = np.percentile(boots, [(1 - ci) / 2 * 100, (1 + ci) / 2 * 100])
    return _fisher_mean(r), float(lo), float(hi)


def p1_block(rows: Sequence[dict], key: str, n_boot: int = N_BOOT, seed: int = 0,
             seeds: Sequence[int] = CONFIRMATION_SEEDS, cloud: str = "mf") -> dict:
    """H2-P1 for one predictor column: mean within-unit rho over the CONFIRMATION units (Fisher z), unit-cluster
    bootstrap CI. Pass: mean rho >= 0.7 and CI lower bound >= 0.4."""
    u = _units(rows, key, seeds, cloud)
    if len(u) < 2:
        return dict(key=key, n_units=len(u), note="not run", passed=None)
    rhos = [v["rho"] for v in u.values()]
    m, lo, hi = _unit_boot(rhos, n_boot, seed)
    return dict(key=key, n_units=len(u), n_undefined=int(sum(v["undefined"] for v in u.values())),
                unit_rho={f"{d}|{s}": v["rho"] for (d, s), v in u.items()}, mean_rho=m, ci95=[lo, hi],
                passed=bool(m >= 0.7 and lo >= 0.4))


def _breaker(rows, rival: str, n_boot: int, seed: int) -> dict:
    """Mean |rho| of `rival` minus mean |rho| of a (confirmation units); unit-cluster CI. Triggered if the
    CI lower bound is above 0 (the rival beats a), which fails H2-P1 as a mechanism claim."""
    ua, ur = _units(rows, "a_hist", CONFIRMATION_SEEDS), _units(rows, rival, CONFIRMATION_SEEDS)
    common = sorted(set(ua) & set(ur))
    if len(common) < 2:
        return dict(rival=rival, note="not run", triggered=None)
    d = np.array([abs(ur[u]["rho"]) - abs(ua[u]["rho"]) for u in common])
    m, lo, hi = _boot_mean_ci(d, n_boot, seed)
    return dict(rival=rival, n_units=len(common), mean_abs_rho_diff=m, ci95=[lo, hi], triggered=bool(lo > 0))


def _p2(rows) -> dict:
    """H2-P2 transfer: AUROC of a for E >= 0.8 on confirmation cells; threshold from the other dataset only.
    "not estimable" if either dataset has fewer than 10 cells in either class."""
    sel = [r for r in rows if r.get("cloud", "mf") == "mf" and r["seed"] in CONFIRMATION_SEEDS]
    a, e = _col(sel, "a_hist"), _col(sel, "E")
    ds = np.array([r["dataset"] for r in sel])
    lab = (e >= SATURATED).astype(int)
    counts = {str(d): dict(n_pos=int(lab[ds == d].sum()), n_neg=int((1 - lab[ds == d]).sum())) for d in np.unique(ds)}
    if len(counts) < 2 or any(min(c["n_pos"], c["n_neg"]) < 10 for c in counts.values()):
        return dict(status="not estimable", reason="fewer than 10 cells in a class on some dataset", counts=counts)
    return dict(status="estimated", counts=counts, transfer=_lodo_auroc(a, lab, ds),
                note="threshold chosen on the other dataset only; AUROC is threshold-free")


def h2b(rows: Sequence[dict], n_boot: int = N_BOOT, seed: int = 0) -> dict:
    """H2b: across-seed SD of E vs mean distance to the 25 nearest training rows, per trigger recipe
    (dataset, cost, sign, magnitude). Spearman rho with a percentile bootstrap CI resampling recipes."""
    groups: Dict[tuple, List[dict]] = {}
    for r in rows:
        groups.setdefault((r["dataset"], r["cost"], r["sign"], r["magnitude"]), []).append(r)
    sd_e, dist, names = [], [], []
    for k, g in groups.items():
        if len(g) < 2 or any(r.get("mean_knn_dist") is None for r in g):
            continue
        sd_e.append(np.std([r["E"] for r in g], ddof=1))
        dist.append(np.mean([r["mean_knn_dist"] for r in g]))
        names.append(k[0])
    if len(sd_e) < 3:
        return dict(n_groups=len(sd_e), note="not run")
    sd_e, dist = np.array(sd_e), np.array(dist)
    rho, lo, hi = _spearman_cluster_ci(dist, sd_e, np.arange(len(sd_e)), n_boot, seed)
    return dict(n_groups=int(len(sd_e)), rho=rho, ci95=[lo, hi],
                note="bootstrap resamples trigger recipes, not seeds")


def h2_report(rows: Sequence[dict], n_boot: int = N_BOOT, seed: int = 0) -> dict:
    """H2 report. The only pass set is the confirmation units (seeds 2024, 7, 99, 314, 2718); discovery units are
    diagnostics. `a_hist` (alpha 1.0) is primary, `a_hist_a05` (alpha 0.5) the required sensitivity."""
    rows = list(rows)
    prim = [r for r in rows if r.get("cloud", "mf") == "mf"]
    p_a1 = p1_block(rows, "a_hist", n_boot, seed)
    p_a05 = p1_block(rows, "a_hist_a05", n_boot, seed)
    breaker = _breaker(rows, "knn_purity", n_boot, seed)
    both = [p_a1.get("passed"), p_a05.get("passed")]
    p1 = dict(primary_alpha_1=p_a1, sensitivity_alpha_05=p_a05,
              passed=(None if None in both else bool(all(both))),
              passed_as_mechanism_claim=(None if None in both or breaker.get("triggered") is None
                                         else bool(all(both) and not breaker["triggered"])),
              pass_rule="mean within-unit rho >= 0.7 and unit-cluster CI lower bound >= 0.4 at BOTH alpha; "
                        "confirmation seeds only",
              discovery_units_diagnostic=p1_block(rows, "a_hist", n_boot, seed, seeds=DISCOVERY_SEEDS),
              pooled_rho_diagnostic=(_rho(_col(prim, "a_hist"), _col(prim, "E")) if len(prim) > 2 else None))
    oos, inf = _col(prim, "out_of_support"), _col(prim, "infeasible_share")
    return dict(
        n_points=len(rows), n_primary_cloud=len(prim),
        n_by_dataset={d: sum(r["dataset"] == d for r in prim) for d in sorted({r["dataset"] for r in prim})},
        out_of_support_share_mean=None if np.all(np.isnan(oos)) else float(np.nanmean(oos)),
        infeasible_share_mean=None if np.all(np.isnan(inf)) else float(np.nanmean(inf)),
        H2_P1=p1, breaker_knn_purity=breaker, H2_P2=_p2(rows),
        competitors={k: p1_block(rows, k, n_boot, seed) for k in ("knn_purity", "signed_shap")},
        exploratory={k: p1_block(rows, k, n_boot, seed) for k in ("a_before", "a_kde", "a_hist_constant")},
        secondary_shap_cloud=p1_block(rows, "a_hist", n_boot, seed, cloud="shap"),
        H2b_exploratory=h2b(prim, n_boot, seed))
