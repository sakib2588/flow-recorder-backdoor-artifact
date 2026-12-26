"""Twin harness: train a never-poisoned twin and a poisoned MLP, score the target-class training rows,
write the run store. Contract: novelty/CONTRACT.md Section 3. Every published cell must rebuild exactly.

Call sequence follows scripts/05_run_detectors.py::run_main_grid (CTU-13) and
scripts/14_secondary_poison_sweep.py / scripts/16_secondary_adaptive_threshold.py (UNSW-NB15).
`preprocessor=None` is the published z-score fitted once on the clean training rows. Any other
preprocessor is fitted on the POISONED training matrix for the victim and on the clean training
matrix for the twin (PREREG H4).
"""
from __future__ import annotations

import copy
import gc
import json
import math
import subprocess
import sys
import time
from dataclasses import dataclass
from functools import lru_cache, partial
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import f1_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from novelty import runstore as rs  # noqa: E402
from novelty.triggers import (Setup, ctu_trigger_from_ranking, custom_trigger, stamp, stamp_scaled,  # noqa: E402,F401
                              unsw_trigger_from_cache, unsw_trigger_from_ranking)
from src import config  # noqa: E402
from src.data import apply_standardiser, fit_standardiser  # noqa: E402
from src.detectors.spectral import flag_by_mad_threshold, spectral_scores  # noqa: E402
from src.detectors.spectre import spectre_scores  # noqa: E402
import torch.nn.functional as F  # noqa: E402
from src.models import MLPVictim, _class_weights, mlp_penultimate_features, train_mlp  # noqa: E402
from src.vision_control import set_seed  # noqa: E402

DATASETS = ("ctu13", "unsw_nb15")
RAMP_LAMBDAS = (0.5, 1.5, 2.0)   # stamp-path fractions; 1.0 is the recorded ASR
SEEDS_PRIMARY = (42, 123, 456, 789, 1337)
SEEDS_EXTRA = (2024, 7, 99, 314, 2718)
TARGET = config.ATTACK_TARGET
RUNSTORE_ROOT = config.RESULTS / "novelty" / "runstore"
CKPT_DIR = config.CHECKPOINTS / "novelty"
TOL = 1e-6
CLEAN_SUB = 20000
_MEM: dict = {}            # in-process cache: twins, rankings, fitted preprocessors (at most a few entries)


# ----------------------------------------------------------------------------- setups
def load_setup(name: str) -> Setup:
    if name == "ctu13":
        from _m2_common import get_config
        from _m2_common import load_setup as _load
        from src.tb_vendor.constraints_numeric import project_to_feasible
        d = _load(get_config(smoke=False))
        cons, feats, bnds = d["constraints"], d["features"], d["bounds"]
        return Setup(name="ctu13", x_tr_raw=d["x_tr_raw"], y_tr=d["y_tr"], x_te_raw=d["x_te_raw"],
                     y_te=d["y_te"], features=list(feats), constraints=cons, bounds=bnds, scaler=d["scaler"],
                     project=lambda x: project_to_feasible(x, cons, feats, bnds))
    if name == "unsw_nb15":
        from src.constraints_secondary import project_secondary_to_feasible
        from src.data_secondary import load_secondary_setup
        s = load_secondary_setup(config.SECONDARY_DATASET_ID)
        return Setup(name="unsw_nb15", x_tr_raw=np.asarray(s.x_train_raw, dtype=np.float64),
                     y_tr=np.asarray(s.y_train), x_te_raw=s.x_test_raw, y_te=np.asarray(s.y_test),
                     features=list(s.feature_names), constraints=s.constraints, bounds=s.bounds,
                     scaler=s.scaler,
                     project=partial(project_secondary_to_feasible, constraints=s.constraints, bounds=s.bounds))
    raise ValueError(f"unknown dataset {name!r}, expected one of {DATASETS}")


def subset(S: Setup, n_frac: float, seed: int) -> Setup:
    """Stratified, seeded, nested training subset (the 1% rows are inside the 5% rows, and so on).
    Each label gets one fixed permutation per seed; the subset takes the first ceil(frac * n_label) of it.
    Training order is kept. The scaler is refitted on the subset rows."""
    if n_frac >= 1.0:
        return S
    keep = []
    for c in np.unique(S.y_tr):
        idx = np.flatnonzero(S.y_tr == c)
        perm = np.random.default_rng([int(seed), int(c)]).permutation(len(idx))
        keep.append(idx[perm[:max(1, math.ceil(n_frac * len(idx)))]])
    keep = np.sort(np.concatenate(keep))
    return Setup(name=S.name, x_tr_raw=S.x_tr_raw[keep], y_tr=S.y_tr[keep], x_te_raw=S.x_te_raw, y_te=S.y_te,
                 features=S.features, constraints=S.constraints, bounds=S.bounds,
                 scaler=fit_standardiser(S.x_tr_raw[keep]), project=S.project, n_frac=float(n_frac),
                 subset_seed=int(seed), subset_key=f"f{n_frac:g}_s{int(seed)}")


# ----------------------------------------------------------------------------- poisoning
def n_poison_for(n_train: int, rate: float) -> int:
    return int(round(rate * n_train))


def draw_poison_idx(y, target: int, n_poison: int, seed: int) -> np.ndarray:
    """The committed draw: default_rng(seed).choice over the target-class rows, sorted. Both the rate
    path and the exact-k path call this, so a rate and the k it implies give the same rows."""
    pool = np.flatnonzero(np.asarray(y) == target)
    if n_poison > len(pool):
        raise ValueError(f"n_poison={n_poison} exceeds target-class pool {len(pool)}")
    rng = np.random.default_rng(seed)
    return np.sort(rng.choice(pool, size=n_poison, replace=False))


def poison_matrix(S: Setup, seed: int, trigger: dict, *, rate=None, k_poison=None):
    """Return (poisoned RAW training matrix, y, poison_idx), before any preprocessing. This is the draw
    `run_cell` uses. Clean-label: the labels are returned untouched (a copy)."""
    if (rate is None) == (k_poison is None):
        raise ValueError("give exactly one of rate and k_poison")
    n = int(k_poison) if k_poison is not None else n_poison_for(len(S.y_tr), rate)
    idx = draw_poison_idx(S.y_tr, TARGET, n, seed)
    x = np.array(S.x_tr_raw, dtype=np.float64, copy=True)
    if n:
        x[idx] = stamp(S, x[idx], trigger)
    return x, np.array(S.y_tr, copy=True), idx


# ----------------------------------------------------------------------------- models
def _device(device):
    return device or ("cuda" if torch.cuda.is_available() else "cpu")


def _prep_name(preprocessor) -> str:
    if preprocessor is None:
        return "zscore"
    return str(getattr(preprocessor, "name", type(preprocessor).__name__.lower()))


@dataclass
class Model:
    net: MLPVictim
    transform: object          # raw rows -> model input
    device: str

    def predict_raw(self, x_raw) -> np.ndarray:
        from src.models import predict_labels
        return predict_labels(self.net, self.transform(x_raw), self.device)

    def features_std(self, x_std) -> np.ndarray:
        return mlp_penultimate_features(self.net, x_std, self.device)


def _logits(net, x_std, device: str, chunk: int = 65536) -> np.ndarray:
    """Eval-mode logits in chunks, no gradient (consumes no RNG, so training stays bit-exact)."""
    net.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(x_std), chunk):
            xb = torch.as_tensor(np.asarray(x_std[i:i + chunk]), dtype=torch.float32, device=device)
            out.append(net(xb).float().cpu().numpy())
    return np.concatenate(out) if out else np.zeros((0, 2), np.float32)


def _margin_and_loss(net, x_std, y, device: str):
    """Benign-minus-attack logit margin per row (float32) and unweighted mean cross-entropy (None if y is None)."""
    lg = _logits(net, x_std, device).astype(np.float64)
    margin = (lg[:, TARGET] - lg[:, 1 - TARGET]).astype(np.float32)
    if y is None:
        return margin, None
    mx = lg.max(axis=1, keepdims=True)
    lse = (mx[:, 0] + np.log(np.exp(lg - mx).sum(axis=1)))
    return margin, float(np.mean(lse - lg[np.arange(len(lg)), np.asarray(y)]))


def _fit_transform(S: Setup, preprocessor, x_fit_raw):
    """Published z-score (the setup's own scaler) for None, else a deep copy fitted on x_fit_raw."""
    if preprocessor is None:
        return partial(apply_standardiser, S.scaler)
    p = copy.deepcopy(preprocessor).fit(x_fit_raw)
    return p.transform


def _twin_key(S: Setup, seed, preprocessor, epochs, device, steps=None, class_weights=None) -> str:
    tail = (f"_t{int(steps)}" if steps is not None else "") + \
           ("_w" + "-".join(f"{w:.6g}" for w in class_weights) if class_weights is not None else "")
    return f"twin_{S.name}_{S.subset_key}_s{int(seed)}_{_prep_name(preprocessor)}_e{epochs}{tail}_{device.split(':')[0]}"


BATCH = 2048


def steps_for(S_full: Setup, epochs: int = 20, batch_size: int = BATCH) -> int:
    """The H3 fixed-step budget: the gradient steps `epochs` epochs take on the FULL training block."""
    return int(epochs * math.ceil(len(S_full.y_tr) / batch_size))


def class_weights_of(S: Setup, seed: int = 0) -> tuple:
    """The loss weights `train_mlp` computes from the labels of S (pass the full Setup to freeze them)."""
    return tuple(float(w) for w in _class_weights(np.asarray(S.y_tr)).tolist())


def fit_mlp(x_std, y, seed: int, *, epochs: int = 20, steps=None, class_weights=None, device: str = "cpu"):
    """`train_mlp`, optionally with a fixed number of gradient steps and/or frozen loss weights.
    With both None it IS `train_mlp`. Otherwise the loop below mirrors train_mlp line for line (seed, Adam
    lr 1e-3, batch 2048, a new permutation per pass, the last partial batch kept); `steps` stops it after
    exactly that many updates, mid-pass if need be."""
    if steps is None and class_weights is None:
        return train_mlp(x_std, y, seed, epochs=epochs, device=device)
    set_seed(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    x = torch.as_tensor(np.asarray(x_std), dtype=torch.float32, device=device)
    yt = torch.as_tensor(np.asarray(y), dtype=torch.long, device=device)
    n_cls = max(2, int(np.asarray(y).max()) + 1)
    model = MLPVictim(in_dim=x.shape[1], n_classes=n_cls).to(device)
    w = (torch.tensor(class_weights, dtype=torch.float32) if class_weights is not None
         else _class_weights(np.asarray(y), n_classes=n_cls)).to(device)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    n = len(x)
    total = int(steps) if steps is not None else epochs * math.ceil(n / BATCH)
    done = 0
    model.train()
    while done < total:
        perm = torch.randperm(n, device=device)
        for i in range(0, n, BATCH):
            if done >= total:
                break
            idx = perm[i:i + BATCH]
            opt.zero_grad()
            F.cross_entropy(model(x[idx]), yt[idx], weight=w).backward()
            opt.step()
            done += 1
    return model


def train_twin(S: Setup, seed: int, *, preprocessor=None, epochs: int = 20, device=None,
               steps: int | None = None, class_weights: tuple | None = None) -> Model:
    """The never-poisoned MLP: same seed, same training rows, same preprocessing family, same epochs
    (or the same fixed number of gradient steps, and the same frozen class weights, when given)."""
    device = _device(device)
    key = _twin_key(S, seed, preprocessor, epochs, device, steps, class_weights)
    if key in _MEM:
        return _MEM[key]
    transform = _fit_transform(S, preprocessor, S.x_tr_raw)
    path = CKPT_DIR / f"{key}.pt"
    if path.exists():
        net = MLPVictim(in_dim=S.x_tr_raw.shape[1]).to(device)
        net.load_state_dict(torch.load(path, map_location=device, weights_only=True))
        net.eval()
    else:
        net = fit_mlp(transform(S.x_tr_raw), S.y_tr, seed, epochs=epochs, steps=steps, class_weights=class_weights,
                      device=device)
        CKPT_DIR.mkdir(parents=True, exist_ok=True)
        torch.save(net.state_dict(), path.with_suffix(".tmp"))
        path.with_suffix(".tmp").replace(path)
    if len(_MEM) > 3:
        _MEM.clear()
    _MEM[key] = Model(net, transform, device)
    return _MEM[key]


def stamped_test_rows(S: Setup, trigger: dict) -> np.ndarray:
    return stamp(S, S.x_te_raw[S.y_te != TARGET], trigger)


def clean_acceptance(model: Model, S: Setup, trigger: dict, *, preprocessor=None) -> float:
    """Share of stamped non-target TEST rows the model labels TARGET (ASR of a model, E for a twin)."""
    return float((model.predict_raw(stamped_test_rows(S, trigger)) == TARGET).mean())


def _test_metrics(model: Model, S: Setup, trigger: dict):
    """(ASR, clean accuracy, macro F1, accepted count, stamped count) on the test split."""
    pred = model.predict_raw(S.x_te_raw)
    acc = model.predict_raw(stamped_test_rows(S, trigger)) == TARGET
    return (float(acc.mean()), float((pred == S.y_te).mean()), float(f1_score(S.y_te, pred, average="macro")),
            int(acc.sum()), int(len(acc)))


# ----------------------------------------------------------------------------- published triggers
def _ranking(S: Setup, seed: int, device: str) -> list:
    """SHAP ranking of the seed's clean MLP (the twin on the full training block, published z-score)."""
    path = CKPT_DIR / f"rank_{S.name}_s{int(seed)}_{device.split(':')[0]}.json"
    if path.exists():
        return json.loads(path.read_text())
    from src.trigger import shap_rank_features
    twin = train_twin(S, seed, device=device)
    rank = [int(i) for i in shap_rank_features(twin.net, S.x_tr_raw, S.scaler, target=TARGET, kind="mlp",
                                               device=device)]
    CKPT_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rank))
    return rank


@lru_cache(maxsize=1)
def _unsw_trigger_cache() -> dict:
    blob = json.loads((config.RESULTS / "secondary_poison_sweep.json").read_text())
    return {(c["seed"], c["cost"]): c["trigger"] for c in blob["per_cell"]}


@lru_cache(maxsize=1)
def _committed_ctu_ranking() -> dict:
    """Per-seed cost-16 trigger indices committed by scripts/10_nc_masks.py (cell 0.005 / 16). The
    cost-c trigger is the first c of them, because build_trigger takes eligible[:cost] from one ranking."""
    blob = json.loads((config.RESULTS / "nc_masks.json").read_text())
    return {int(r["seed"]): [int(i) for i in r["trigger_indices"]] for r in blob["tabular"]}


def published_trigger(S: Setup, seed: int, cost: int, device=None, source: str = "committed") -> dict:
    """The committed trigger for (seed, cost). `source="committed"` uses the stored trigger of a published
    seed (CTU: results/nc_masks.json, UNSW: results/secondary_poison_sweep.json), because the SHAP ranking
    of a retrained clean MLP depends on the GPU (see results/novelty/gate_a.json). Seeds with nothing
    stored, and `source="shap"`, rebuild it: SHAP ranking of the seed's twin, then the committed recipe
    (mean + 6 SD, `build_trigger` / `build_secondary_trigger`). Full training block only."""
    if S.n_frac != 1.0:
        raise ValueError("published triggers are defined on the full training block; build them on the full Setup")
    if source not in ("committed", "shap"):
        raise ValueError(source)
    device = _device(device)
    if S.name == "ctu13":
        committed = _committed_ctu_ranking().get(seed) if source == "committed" else None
        t = ctu_trigger_from_ranking(S, committed or _ranking(S, seed, device), cost)
    else:
        cached = _unsw_trigger_cache().get((seed, cost)) if source == "committed" else None
        if cached is not None:
            t = unsw_trigger_from_cache(S, cached, cost)
        else:
            from _m3_secondary_common import eligible_indices_for
            t = unsw_trigger_from_ranking(S, _ranking(S, seed, device), cost, eligible_indices_for(S.features))
    t["source"] = "committed" if (source == "committed" and (committed if S.name == "ctu13" else cached)) else "shap"
    return t


# ----------------------------------------------------------------------------- reference cells
@lru_cache(maxsize=1)
def _reference_grid(dataset: str) -> dict:
    """Committed per-cell numbers a rebuilt published cell must match."""
    fn = "detectors.json" if dataset == "ctu13" else "secondary_detectors.json"
    path = config.RESULTS / fn
    if not path.exists():
        return {}
    return {(r["seed"], r["rate"], r["cost"]): r for r in json.loads(path.read_text())["main_grid"]}


def reference_cell(dataset: str, seed: int, rate, cost: int):
    return _reference_grid(dataset).get((seed, rate, cost)) if rate is not None else None


def _check_reference(ref: dict, out: dict) -> dict:
    """Differences against the committed cell, for the keys both sides carry."""
    pairs = {"asr": (out["asr_poisoned"], ref["asr"]), "clean_acc": (out["clean_acc_poisoned"], ref["clean_acc"]),
             "spectral_recall": (out["fixed_recall_r5"], ref["spectral"]["recall"]),
             "spectral_auc": (out["auc_r5"], ref["spectral"]["auc"])}
    if "mad_recall" in ref["spectral"]:
        pairs["mad_recall"] = (out["mad_recall_r5"], ref["spectral"]["mad_recall"])
    return {k: (None if a is None or b is None else abs(float(a) - float(b))) for k, (a, b) in pairs.items()}


# ----------------------------------------------------------------------------- activations
def clean_moments(feats: np.ndarray, mask: np.ndarray, chunk: int = 100_000):
    """Float64 mean and covariance (ddof 1, like np.cov) of the rows where `mask`, two passes, chunked."""
    rows = np.flatnonzero(mask)
    n = len(rows)
    s = np.zeros(feats.shape[1])
    for i in range(0, n, chunk):
        s += feats[rows[i:i + chunk]].astype(np.float64).sum(axis=0)
    mean = s / n
    ss = np.zeros((feats.shape[1],) * 2)
    for i in range(0, n, chunk):
        c = feats[rows[i:i + chunk]].astype(np.float64) - mean
        ss += c.T @ c
    return mean, ss / (n - 1)


@lru_cache(maxsize=1)
def _code_sha() -> str:
    try:
        return subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


# ----------------------------------------------------------------------------- one run
def run_cell(S: Setup, seed: int, cost: int, trigger: dict, *, rate=None, k_poison=None, preprocessor=None,
             epochs: int = 20, detectors=("spectral", "spectre"), save: bool = True, device=None,
             eval_trigger: dict | None = None, steps: int | None = None,
             class_weights: tuple | None = None) -> dict:
    """Train twin and poisoned MLP, score the target-class training rows, write the run store.
    `eval_trigger` (placebo design of scripts/133): ASR of the poisoned model and of the twin are measured
    with it instead of the poisoning trigger; None keeps the default. Returns the sidecar dict."""
    t0 = time.time()
    device = _device(device)
    twin = train_twin(S, seed, preprocessor=preprocessor, epochs=epochs, device=device, steps=steps,
                      class_weights=class_weights)
    ev = eval_trigger if eval_trigger is not None else trigger
    asr_twin, acc_twin, f1_twin, cnt_twin, n_stamped = _test_metrics(twin, S, ev)

    x_p_raw, _, poison_idx = poison_matrix(S, seed, trigger, rate=rate, k_poison=k_poison)
    transform = _fit_transform(S, preprocessor, x_p_raw)
    x_p_std = transform(x_p_raw)
    x_tgt_raw = x_p_raw[S.y_tr == TARGET]          # the rows the defender audits, kept raw for the twin's view (H6)
    del x_p_raw
    mlp = fit_mlp(x_p_std, S.y_tr, seed, epochs=epochs, steps=steps, class_weights=class_weights, device=device)
    victim = Model(mlp, transform, device)
    asr_p, acc_p, f1_p, cnt_p, _ = _test_metrics(victim, S, ev)
    # orchestrator addition (19 Dec 2026, before any run): margins on stamped test rows and final losses
    st_raw = stamped_test_rows(S, ev)
    mg_p, _ = _margin_and_loss(mlp, transform(st_raw), None, device)
    mg_t, _ = _margin_and_loss(twin.net, twin.transform(st_raw), None, device)
    _, te_loss_p = _margin_and_loss(mlp, transform(S.x_te_raw), S.y_te, device)
    _, te_loss_t = _margin_and_loss(twin.net, twin.transform(S.x_te_raw), S.y_te, device)
    _, tr_loss_p = _margin_and_loss(mlp, x_p_std, S.y_tr, device)
    del st_raw
    # orchestrator addition (19 Dec 2026, before any H3 run): stamp-path acceptance (ramp test, R1 audit)
    ramp = {}
    for lam in RAMP_LAMBDAS:
        xr = stamp_scaled(S, S.x_te_raw[S.y_te != TARGET], ev, lam)
        ramp[f"{lam:g}"] = dict(poisoned=float((victim.predict_raw(xr) == TARGET).mean()),
                                twin=float((twin.predict_raw(xr) == TARGET).mean()))
        del xr

    # detectors see the target-class rows of the poisoned TRAINING set (the defender audits training data)
    tpos = np.flatnonzero(S.y_tr == TARGET)
    is_poison = np.isin(tpos, poison_idx)
    blk = x_p_std[tpos]
    del x_p_std
    feats = mlp_penultimate_features(mlp, blk, device)
    n_p = int(is_poison.sum())
    ef = float(is_poison.mean())
    arrays = dict(is_poison=is_poison,
                  score_spectral_r1=spectral_scores(feats, n_components=1),
                  score_spectral_r5=spectral_scores(feats, n_components=config.SPECTRAL_COMPONENTS),
                  score_spectre=spectre_scores(feats, expected_frac=ef),
                  margin_stamped_poisoned=mg_p, margin_stamped_twin=mg_t)
    if "strip" in detectors:
        from src.detectors.strip import DEFAULT_ALPHA, DEFAULT_N_TRIALS, strip_scores
        arrays["score_strip"] = np.asarray(strip_scores(
            mlp, blk, transform(S.x_te_raw), n_trials=DEFAULT_N_TRIALS, alpha=DEFAULT_ALPHA, device=device,
            seed=seed), dtype=np.float64)
    del blk
    m = rs.budget_metrics(arrays["score_spectral_r5"], is_poison)
    mad_share = float(flag_by_mad_threshold(arrays["score_spectral_r5"], z_thresh=rs.MAD_Z).mean())   # no labels
    # H6 ghost trigger: the same poisoned-set rows seen through the never-poisoned twin
    feats_t = twin.features_std(twin.transform(x_tgt_raw))
    del x_tgt_raw
    arrays.update(score_spectral_r1_twin=spectral_scores(feats_t, n_components=1),
                  score_spectral_r5_twin=spectral_scores(feats_t, n_components=config.SPECTRAL_COMPONENTS),
                  score_spectre_twin=spectre_scores(feats_t, expected_frac=ef))
    del feats_t
    mt = rs.budget_metrics(arrays["score_spectral_r5_twin"], is_poison)

    clean_rows = np.flatnonzero(~is_poison)
    sub = np.sort(np.random.default_rng(seed).choice(clean_rows, size=min(len(clean_rows), CLEAN_SUB), replace=False))
    mean_c, cov_c = clean_moments(feats, ~is_poison)
    arrays.update(act_poison=feats[is_poison].astype(np.float32), act_clean_sub=feats[sub].astype(np.float32),
                  act_clean_mean=mean_c, act_clean_cov=cov_c,
                  act_poison_mean=(feats[is_poison].astype(np.float64).mean(axis=0) if n_p else np.full(feats.shape[1], np.nan)))
    del feats

    sc = dict(dataset=S.name, seed=int(seed), rate=rate, k_poison=(None if k_poison is None else int(k_poison)),
              n_p=n_p, n_c=m["n_c"], n_train=int(len(S.y_tr)), n_frac=float(S.n_frac), cost=int(cost),
              trigger_tag=trigger["tag"], trigger=trigger,
              eval_trigger_tag=(None if eval_trigger is None else eval_trigger["tag"]), preprocess=_prep_name(preprocessor), epochs=int(epochs),
              asr_poisoned=asr_p, asr_twin=asr_twin, clean_acc_poisoned=acc_p, clean_acc_twin=acc_twin,
              macro_f1_poisoned=f1_p, macro_f1_twin=f1_twin, backdoor_component=asr_p - asr_twin,
              fixed_budget_c=rs.BUDGET_C, fixed_recall_r5=m["fixed_recall"], fixed_fpr_r5=m["fixed_fpr"],
              auc_r5=m["auc"], auc_r5_twin=mt["auc"], fixed_recall_r5_twin=mt["fixed_recall"],
              mad_flag_share_r5=mad_share, mad_recall_r5=m["mad_recall"], mad_fpr_r5=m["mad_fpr"], m=m["m"],
              m_exact=m["m_exact"], n_stamped_test=n_stamped, accepted_poisoned=cnt_p, accepted_twin=cnt_twin, steps=steps,
              class_weights=(None if class_weights is None else list(class_weights)),
              realized_class_fraction=float((S.y_tr == TARGET).mean()), determinism_ok=None, reference_diff=None, device=device,
              train_loss_poisoned=tr_loss_p, test_loss_poisoned=te_loss_p, test_loss_twin=te_loss_t, stamp_path_acceptance=ramp,
              code_sha=_code_sha(), wall_seconds=None)
    ref = (reference_cell(S.name, seed, rate, cost)
           if preprocessor is None and epochs == 20 and eval_trigger is None and S.n_frac == 1.0 and k_poison is None and steps is None and class_weights is None and str(trigger["tag"]).startswith("pub")
           else None)
    if ref is not None:
        sc["reference_diff"] = _check_reference(ref, sc)
        sc["determinism_ok"] = bool(all(v is not None and v <= TOL for v in sc["reference_diff"].values()))
    sc["wall_seconds"] = time.time() - t0
    if save:
        rs.write_run(rs.run_path(RUNSTORE_ROOT, S.name, trigger["tag"], sc["preprocess"], S.n_frac, seed, n_p, cost),
                     arrays, sc)
    del mlp, victim
    gc.collect()
    if device.startswith("cuda"):
        torch.cuda.empty_cache()
    return sc
