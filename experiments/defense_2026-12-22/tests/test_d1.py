"""Tests for code/blind_check.py and code/judge_d1.py. Synthetic data only, no real table."""
import os, pathlib, sys
import numpy as np
import pytest

HERE = pathlib.Path(__file__).resolve().parent.parent
HARNESS = "core"
os.environ.setdefault("C4_ROOT", HARNESS)
sys.path[:0] = [str(HERE / "code")]
import blind_check as B
import judge_d1 as J
from sig3 import sig3_keys

BLIND = np.array([0, 1, 2, 3]); ALL = np.arange(6); LIN = [0]


def synthetic(n_ben=300, n_att=300, n_pick=40, seed=0):
    """Attacks look alike in visible fields; the trigger is in hidden field 4 only. Copies of picked attacks, benign label."""
    rng = np.random.default_rng(seed)
    ben = rng.normal(0.0, 1.0, (n_ben, 6)); att = rng.normal(0.0, 1.0, (n_att, 6)); att[:, :4] += 3.0
    ben[:, 4:] = 0.0; att[:, 4:] = 0.0
    X = np.vstack([ben, att]).astype(np.float32)
    lab = np.r_[np.zeros(n_ben, np.int8), np.ones(n_att, np.int8)]
    pick = np.arange(n_ben, n_ben + n_pick)                    # originals of the copies are absent from the base
    keep = np.setdiff1d(np.arange(len(X)), pick)
    E = X[pick].copy(); E[:, 4] = 5.0
    Xtr = np.vstack([X[keep], E]); ltr = np.r_[lab[keep], np.zeros(n_pick, np.int8)]
    return Xtr, ltr, len(keep)


def test_hidden_trigger_flagged_by_blind_view_not_by_all_view():
    Xtr, ltr, nB = synthetic()
    fold = B.folds(sig3_keys(Xtr[:, BLIND]), seed=1)
    s_blind = B.oof_scores(Xtr, ltr, BLIND, LIN, fold, 1)
    s_all = B.oof_scores(Xtr, ltr, ALL, LIN, fold, 1)
    fb = B.label_drop(s_blind, ltr)[nB:].mean()
    fa = B.label_drop(s_all, ltr)[nB:].mean()
    assert fb >= 0.8 and fa <= 0.2, (fb, fa)


def test_clean_separable_data_drops_almost_nothing():
    rng = np.random.default_rng(2)
    X = np.vstack([rng.normal(0, 0.1, (300, 4)), rng.normal(10, 0.1, (300, 4))]).astype(np.float32)
    lab = np.r_[np.zeros(300, np.int8), np.ones(300, np.int8)]
    fold = B.folds(sig3_keys(X), seed=2)
    s = B.oof_scores(X, lab, np.arange(4), [0], fold, 2)
    assert B.label_drop(s, lab)[lab == 0].mean() <= 0.01


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_groups_never_split_between_folds(seed):
    A = np.random.default_rng(seed).integers(0, 4, (400, 3)).astype(np.float32)   # many repeated keys
    keys = sig3_keys(A)
    fold = B.folds(keys, seed)
    assert B.one_fold_per_group(keys, fold)
    assert len(np.unique(fold)) > 1


def test_lin_remap_matches_full_prep():
    X = np.random.default_rng(3).normal(0, 50, (60, 8)); LIN8 = [0, 3, 6]; view = np.array([6, 1, 3, 0, 7])
    assert B.view_lin(view, LIN8) == [3, 2, 0]
    Zf, _ = B.C.prep(X, LIN8)
    Zv, _ = B.C.prep(X[:, view], B.view_lin(view, LIN8))
    np.testing.assert_allclose(Zv, Zf[:, view], rtol=1e-6, atol=1e-6)


def test_match_flags_hand_made():
    A = np.array([[1.0, 2.0], [1.004, 2.0], [3.0, 4.0], [1.0, 2.0], [5.0, 6.0]])
    lab = np.array([1, 0, 0, 0, 1], np.int8)
    got = B.match_flags(sig3_keys(A), lab)
    assert got.tolist() == [False, True, False, True, False]


# ---- judge: rows built by hand -------------------------------------------------------------
CFG = "cic_wide_nprobe.npz|fit1|rate0.01|edits c2|split blocks5|reach 27 cols|smoke0|present0|D1v1"


def seed_rows(seed, informative=True, blind_added=0.0, blind_gate=True, clean_gate=True, benign=0.0, cfg=CFG):
    out = []
    def add(cond, arm, rule, added, gate, ben):
        out.append(dict(kind="arm", seed=seed, condition=cond, arm=arm, rule=rule, accepted=0.5, added=added, gate=gate,
                        benign_dropped_share=ben, recall=0.8, recall_loss=0.0, extra_false_alarms=0.0, config=cfg))
    und = 0.6 if informative else 0.1
    for r in ("strict", "cut"):
        for arm in ("blind", "all", "random", "match", "undefended", "twin", "none"):
            added = {"blind": blind_added, "undefended": und}.get(arm, 0.0)
            add("MAIN", arm, r, added, blind_gate if arm == "blind" else True, benign if arm == "blind" else 0.0)
        for arm in ("blind", "all", "match", "twin"):
            add("CLEAN", arm, r, None, clean_gate if arm == "blind" else True, benign if arm == "blind" else 0.0)
    out.append(dict(kind="seed-done", seed=seed, config=cfg, seconds=1.0))
    return out


def run(rows, **kw):
    return J.judge(rows, **kw)[0]


def test_judge_uninformative():
    rows = sum((seed_rows(s, informative=(s == 42)) for s in (42, 123, 2026)), [])
    assert run(rows) == "UNINFORMATIVE"


def test_judge_stop_two_informative_fail():
    rows = seed_rows(42, blind_added=0.3) + seed_rows(123, blind_added=0.3) + seed_rows(2026)
    assert run(rows) == "STOP"


def test_judge_continue_one_fail_of_three():
    rows = seed_rows(42) + seed_rows(123, blind_added=0.3) + seed_rows(2026)
    assert run(rows) == "CONTINUE"


def test_judge_incomplete_two_seeds_only():
    assert run(seed_rows(42) + seed_rows(123)) == "INCOMPLETE"


def test_clean_gate_failure_counts_only_in_clean():
    ok = seed_rows(42) + seed_rows(123) + seed_rows(2026)
    assert run(ok) == "CONTINUE"
    bad_clean = seed_rows(42, clean_gate=False) + seed_rows(123, clean_gate=False) + seed_rows(2026)
    assert run(bad_clean) == "STOP"


def test_judge_refuses_smoke_unless_allowed():
    rows = seed_rows(1, cfg=CFG.replace("smoke0", "smoke1"))
    with pytest.raises(ValueError):
        J.judge(rows)
    assert J.judge(rows, allow_smoke=True)[0] in ("INCOMPLETE", "UNINFORMATIVE", "CONTINUE", "STOP")


def test_judge_fails_on_duplicate_row():
    rows = seed_rows(42) + seed_rows(42)[:1]
    with pytest.raises(ValueError):
        J.judge(rows)
