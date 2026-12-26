#!/usr/bin/env python3
"""H4 bounded-input baseline (PREREG draft 3, H4): arms P0 to P2 x triggers T1 to T4 x two poison counts x
seeds, plus the bound-hugging adaptive trigger TBH, the breakers, and the H4-P verdict computed by code.

P0 z-score (published, preprocessor=None); P1 RobustClipZScore (clip at median +- 6 MAD / 0.6745, then
z-score on the clipped data); P2 QuantileUniform (1,000 quantiles, secondary). The harness fits the
preprocessor on the POISONED training matrix for the attacked model and on the clean matrix for the twin
(the twin per arm and seed comes from run_cell). k per dataset = round(0.005 n_target) and round(0.05
n_target) (dose.h4_ks). TBH stamps T1's features at the clip bound of each T1 stamp's sign (bounds fitted on
the CLEAN training data, the attacker's knowledge), run under P1 only.

Breakers (breakers_<dataset>.jsonl, T1, T4 and TBH, every seed and k): share of stamped coordinates left
unclipped by the clip fitted on the poisoned matrix; per-feature median shift vs the clean fit in clean MADs;
any stamped feature above 0.5 labels that run (and, if any run, the cell) "poison-moved".

H4-P is computed on the CONFIRMATION seeds only (dose.h4_primary); all 10 seeds are run. Resumable (jsonl,
settings id, torn-tail repair, same helpers as n30). Not run here: the comparison with the univariate filter
(scripts/113) and the Spectral MAD rule; the report says so.

Run:  python scripts/n40_h4_arms.py --dataset unsw_nb15 [--smoke] [--report-only]
Writes results/novelty/h4/runs_<dataset>.jsonl, breakers_<dataset>.jsonl, h4_report.json.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from novelty import dose  # noqa: E402
from novelty.preprocess import QuantileUniform, RobustClipZScore, median_shift_mad  # noqa: E402

OUT_DIR = ROOT / "results" / "novelty" / "h4"
LOG = ROOT / "logs" / "novelty" / "n40_h4_arms.log"
ARMS = ("P0", "P1", "P2")
TRIGGERS = ("T1", "T2", "T3", "T4")
RATES = (0.005, 0.05)
PROTOCOL_TAG = "h4-draft3:P1=clip6mad,P2=quantile1000,epochs20,k=round(rate*n_target)"


def make_preprocessor(arm: str, seed: int):
    """P0 is None: the harness then uses the published scaler, bit for bit."""
    return {"P0": None, "P1": RobustClipZScore(6.0), "P2": QuantileUniform(1000, seed)}[arm]


def plan(seeds, rates=RATES, arms=ARMS, triggers=TRIGGERS) -> list:
    p = []
    for s in seeds:
        p += [{"arm": a, "trigger": t, "rate": r, "seed": s} for a in arms for t in triggers for r in rates]
        p += [{"arm": "P1", "trigger": "TBH", "rate": r, "seed": s} for r in rates]
    return p


def key(r: dict) -> tuple:
    return (r["arm"], r["trigger"], float(r["rate"]), int(r["seed"]))


def bound_hugging_trigger(S, base: dict, harness) -> dict:
    """TBH: each stamped coordinate of T1 at the clean-fit P1 bound on the side of the T1 stamp (hi if the
    T1 value is above the feature median, lo otherwise). Unbounded (constant) features keep T1's value."""
    pre = RobustClipZScore(6.0).fit(S.x_tr_raw)
    idx = list(base["indices"])
    vals = np.asarray(base["values"], dtype=float)
    bound = np.where(vals > pre.median_[idx], pre.hi_[idx], pre.lo_[idx])
    vals = np.where(np.isfinite(bound), bound, vals)
    return harness.custom_trigger(S, idx, [float(v) for v in vals], "TBH")


def breaker_row(harness, S, seed, name, trig, k, clean_fit) -> dict:
    """Breakers for one (seed, trigger, k): clip fitted on the poisoned matrix vs the clean fit."""
    x_p, _, poison_idx = harness.poison_matrix(S, seed, trig, k_poison=k)
    pfit = RobustClipZScore(6.0).fit(x_p)
    f = list(trig["indices"])
    v = x_p[poison_idx][:, f]
    unclipped = float(np.mean((v >= pfit.lo_[f]) & (v <= pfit.hi_[f])))
    shift = median_shift_mad(clean_fit, pfit)[f]
    return {"seed": int(seed), "trigger": name, "k": int(k), "unclipped_share": unclipped,
            "max_median_shift_mad": float(shift.max()), "poison_moved": bool(shift.max() > 0.5)}


def _targets(S) -> int:
    return int((np.asarray(S.y_tr) == 0).sum())


def _make_triggers(S, harness, seed, trigs, name):
    if name == "TBH":
        base = trigs.get("T1") or dose.make_trigger(S, seed, "T1", harness)
        return bound_hugging_trigger(S, base, harness)
    return dose.make_trigger(S, seed, name, harness)


def run(harness, dataset, seeds, path, smoke, log) -> dict:
    S = harness.load_setup(dataset)
    ks = dose.h4_ks(_targets(S))
    sid = dose.settings_id(dataset, PROTOCOL_TAG)
    dose.repair_tail(path)
    rows = dose.read_rows(path)
    dose.check_settings(rows, sid, path)
    done = {key(r) for r in rows}
    todo = [r for r in plan(seeds, (0.05,) if smoke else RATES, ARMS,
                            ("T1", "T4") if smoke else TRIGGERS) if key(r) not in done]
    written, cur, trigs = 0, None, {}
    for r in todo:
        s, name = r["seed"], r["trigger"]
        if s != cur:
            cur, trigs = s, {}
        if name not in trigs:
            trigs[name] = _make_triggers(S, harness, s, trigs, name)
        trig, k = trigs[name], ks[r["rate"]]
        res = harness.run_cell(S, s, len(trig["indices"]), trig, k_poison=k,
                               preprocessor=make_preprocessor(r["arm"], s), epochs=dose.BASE_EPOCHS,
                               detectors=(), save=False)
        row = {**r, "k": k, "dataset": dataset, "cost": len(trig["indices"]), "settings_id": sid,
               **{c: res[c] for c in dose._SCALARS if c in res}}
        dose.append_row(path, row)
        written += 1
        log(f"{dataset} {r['arm']} {name} k={k} seed={s} B={row['backdoor_component']:.4f}")
    return {"written": written, "planned": len(todo) + len(done), "already_done": len(done)}


def run_breakers(harness, dataset, seeds, path, log) -> dict:
    S = harness.load_setup(dataset)
    ks = dose.h4_ks(_targets(S))
    clean_fit = RobustClipZScore(6.0).fit(S.x_tr_raw)
    sid = dose.settings_id(dataset, PROTOCOL_TAG)
    dose.repair_tail(path)
    rows = dose.read_rows(path)
    dose.check_settings(rows, sid, path)
    done = {(r["seed"], r["trigger"], r["k"]) for r in rows}
    written = 0
    for s in seeds:
        trigs = {}
        for name in ("T1", "T4", "TBH"):
            for k in ks.values():
                if (s, name, k) in done:
                    continue
                if name not in trigs:
                    trigs[name] = _make_triggers(S, harness, s, trigs, name)
                row = {**breaker_row(harness, S, s, name, trigs[name], k, clean_fit), "dataset": dataset,
                       "settings_id": sid}
                dose.append_row(path, row)
                written += 1
                log(f"breaker seed={s} {name} k={k} unclipped={row['unclipped_share']:.3f} "
                    f"shift={row['max_median_shift_mad']:.3f}")
    return {"written": written}


def _by(rows, arm, trig, k, field="backdoor_component") -> dict:
    return {r["seed"]: r[field] for r in rows if r["arm"] == arm and r["trigger"] == trig and r["k"] == k}


def summarize_breakers(brows: list) -> dict:
    out = {}
    for t in sorted({r["trigger"] for r in brows}):
        for k in sorted({r["k"] for r in brows if r["trigger"] == t}):
            sel = [r for r in brows if r["trigger"] == t and r["k"] == k]
            out[f"{t}|{k}"] = {"n_runs": len(sel), "mean_unclipped_share": float(np.mean([r["unclipped_share"] for r in sel])),
                               "max_median_shift_mad": float(max(r["max_median_shift_mad"] for r in sel)),
                               "poison_moved_runs": int(sum(r["poison_moved"] for r in sel))}
    out["P1_label"] = "poison-moved" if any(r["poison_moved"] for r in brows) else "not poison-moved"
    return out


def build_report(rows: list, n_boot: int = 10_000, breakers: list = None) -> dict:
    """Everything in the report is computed here from run rows (and breaker rows)."""
    ks = sorted({r["k"] for r in rows})
    cells = {}
    for arm in ARMS:
        for trig in TRIGGERS + ("TBH",):
            for rate in sorted({float(r["rate"]) for r in rows}):
                k = next((r["k"] for r in rows if float(r["rate"]) == rate), None)
                b = _by(rows, arm, trig, k)
                if b:
                    cells[f"{arm}|{trig}|{rate}"] = {
                        "k": k, "n_seeds_all": len(b),
                        "B_all_seeds_descriptive": dose.seed_bootstrap_ci(list(b.values()), 0.95, n_boot),
                        "asr_poisoned_mean": float(np.mean(list(_by(rows, arm, trig, k, "asr_poisoned").values()))),
                        "asr_twin_mean": float(np.mean(list(_by(rows, arm, trig, k, "asr_twin").values())))}
    rep = {"prereg": "novelty/PREREG_2026-12-18.md H4 (draft 3)", "n_boot": n_boot, "cells": cells,
           "breakers": summarize_breakers(breakers) if breakers else None,
           "secondary_P2": "P2 cells above are secondary: no pass mark",
           "not_run": ["comparison with the univariate filter (scripts/113)", "comparison with the Spectral MAD rule"]}

    def twin_f1(arm):
        vals = {}
        for r in rows:
            if r["arm"] == arm:
                vals.setdefault(r["seed"], set()).add(round(r["macro_f1_twin"], 12))
        return vals
    f0, f1 = twin_f1("P0"), twin_f1("P1")
    inconsistent = sorted(s for s, v in {**f0, **f1}.items() if len(v) != 1)
    loss = {s: next(iter(f0[s])) - next(iter(f1[s])) for s in set(f0) & set(f1) if s not in inconsistent}
    b = {t: {k: _by(rows, "P1", t, k) for k in ks} for t in ("T1", "T4", "TBH")}
    if not rows or not loss:
        rep["h4_primary"] = {"pass": None, "note": "P0/P1 rows missing: not run"}
    else:
        rep["h4_primary"] = dose.h4_primary(b, loss, n_boot)
        rep["h4_primary"]["twin_f1_inconsistent_seeds"] = inconsistent
    return rep


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", default="unsw_nb15", choices=("unsw_nb15", "ctu13"))
    ap.add_argument("--seeds", default="all", help="comma list, 'primary' or 'all'")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--n-boot", type=int, default=10_000)
    a = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    logf = open(LOG, "a")

    def log(msg):
        print(msg)
        logf.write(msg + "\n")
        logf.flush()

    suffix = "_smoke" if a.smoke else ""
    path = OUT_DIR / f"runs_{a.dataset}{suffix}.jsonl"
    bpath = OUT_DIR / f"breakers_{a.dataset}{suffix}.jsonl"
    if not a.report_only:
        from novelty import harness
        seeds = {"primary": harness.SEEDS_PRIMARY, "all": harness.SEEDS_PRIMARY + harness.SEEDS_EXTRA}.get(
            a.seeds) or tuple(int(s) for s in a.seeds.split(","))
        if a.smoke:
            seeds = seeds[:1]
        log(f"done: {run(harness, a.dataset, seeds, path, a.smoke, log)} -> {path}")
        if not a.smoke:
            log(f"breakers: {run_breakers(harness, a.dataset, seeds, bpath, log)} -> {bpath}")
    rep = build_report(dose.read_rows(path), a.n_boot, dose.read_rows(bpath))
    out = OUT_DIR / f"h4_report{suffix}.json"
    out.write_text(json.dumps(rep, indent=1, default=float))
    log(f"H4-P pass = {rep['h4_primary'].get('pass')}; wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
