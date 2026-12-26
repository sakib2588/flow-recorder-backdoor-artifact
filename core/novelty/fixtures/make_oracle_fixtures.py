"""Blind fixtures for the independent oracles G1 (H1/H5 math) and G3 (H2 alignment, H3 alpha fit).

Writes inputs to novelty/fixtures/oracle_inputs/ (copied into the AI reviewer packs) and the generating truth to
novelty/fixtures/oracle_truth.json (NEVER copied into a pack). Deterministic: seed 20261218.
Run: .venv/bin/python novelty/fixtures/make_oracle_fixtures.py
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parent / "oracle_inputs"
TRUTH = Path(__file__).resolve().parent / "oracle_truth.json"
rng = np.random.default_rng(20261218)


def h1_runs():
    """Score arrays with known ROC shapes: step-shaped (wall of clean outliers), binormal, ties, tiny n_p."""
    specs = [
        ("step_lowrate", 600, 110_000, "step", 0.976),
        ("step_midrate", 2_300, 109_000, "step", 0.972),
        ("step_highrate", 11_400, 100_000, "step", 0.968),
        ("binormal_d2", 1_100, 110_000, "binormal", 2.0),
        ("binormal_d4", 1_100, 110_000, "binormal", 4.0),
        ("ties_heavy", 900, 50_000, "ties", 0.9),
        ("tiny_np", 5, 20_000, "binormal", 3.0),
        ("perfect", 500, 30_000, "binormal", 12.0),
    ]
    truth = {}
    for name, n_p, n_c, kind, par in specs:
        if kind == "step":
            wall = int(round((1 - par) * n_c))  # clean outliers placed above every poison row
            clean = rng.normal(0, 1, n_c)
            clean[:wall] = rng.uniform(20, 30, wall)
            poison = rng.uniform(10, 15, n_p)
        elif kind == "binormal":
            clean = rng.normal(0, 1, n_c)
            poison = rng.normal(par, 1, n_p)
        else:
            clean = rng.integers(0, 10, n_c).astype(float)
            poison = rng.integers(5, 12, n_p).astype(float)
        scores = np.concatenate([clean, poison])
        is_poison = np.concatenate([np.zeros(n_c, bool), np.ones(n_p, bool)])
        perm = rng.permutation(len(scores))
        np.savez(OUT / f"h1_{name}.npz", scores=scores[perm], is_poison=is_poison[perm])
        truth[name] = dict(kind=kind, param=par, n_p=n_p, n_c=n_c)
    # H5 activation summaries with a known Tran statistic
    for name, gap in [("h5_sep", 3.0), ("h5_nosep", 0.2)]:
        d = 16
        cov = np.diag(np.linspace(0.5, 2.0, d))
        mu_c = np.zeros(d)
        mu_p = np.zeros(d)
        mu_p[0] = gap
        np.savez(OUT / f"{name}.npz", act_poison_mean=mu_p, act_clean_mean=mu_c, act_clean_cov=cov,
                 n_p=np.array(200), n_target=np.array(20_200))
        truth[name] = dict(gap=gap, lambda_max=2.0)
    return truth


def h2_data():
    """Two-class 3-feature data; stamped probes at benign mode, attack mode, far out of range."""
    n0, n1 = 40_000, 4_000
    x0 = np.column_stack([rng.normal(0, 1, n0), rng.exponential(1, n0), rng.normal(5, 2, n0)])
    x1 = np.column_stack([rng.normal(3, 1, n1), rng.exponential(4, n1), rng.normal(5, 2, n1)])
    x = np.vstack([x0, x1])
    y = np.concatenate([np.zeros(n0, int), np.ones(n1, int)])
    np.savez(OUT / "h2_train.npz", x=x, y=y)
    probes = {"P_benign_mode": [0.0, 0.3], "P_attack_mode": [3.5, 9.0], "P_far_out": [60.0, 400.0]}
    (OUT / "h2_probes.json").write_text(json.dumps(dict(features=[0, 1], probes=probes), indent=2))
    return dict(expected_sign={"P_benign_mode": "+", "P_attack_mode": "-", "P_far_out": "near 0"})


def h3_rows():
    """Per-run B from a known alpha; seeds are the clusters."""
    truth = {}
    rows = []
    for trig, alpha in [("TA", 0.1), ("TB", 0.85)]:
        b0, b1 = 0.0, 1.6
        for seed in range(10):
            seed_shift = rng.normal(0, 0.3)
            for n in [12_670, 63_350, 253_400, 1_267_000]:
                for k in [2, 5, 10, 20, 50, 100, 200, 500, 1000, 5000]:
                    if k > 0.1 * 0.9 * n:
                        continue
                    z = b0 + seed_shift + b1 * (np.log(k) - alpha * np.log(n)) + 0.6 * alpha * np.log(1_267_000)
                    b = 1 / (1 + np.exp(-z)) + rng.normal(0, 0.04)
                    rows.append(dict(trigger=trig, seed=seed, n=n, k=k, B=float(np.clip(b, 0, 1))))
        truth[trig] = dict(alpha=alpha)
    with open(OUT / "h3_rows.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return truth


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    truth = dict(h1=h1_runs(), h2=h2_data(), h3=h3_rows())
    TRUTH.write_text(json.dumps(truth, indent=2))
    print("wrote", sorted(p.name for p in OUT.iterdir()))
