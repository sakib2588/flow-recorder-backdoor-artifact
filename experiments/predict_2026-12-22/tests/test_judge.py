import copy, json, pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "code")); sys.dont_write_bytecode = True
import fit_known as fk, judge_r11 as j, numpy as np
EDITS = ("tL", "wL", "sL", "sA", "tA", "t1", "t2", "w1", "c2", "p2")
def make(tmp, shift=0.0, flat=None, leak=0.0, loss=0.0):
    cells, res = [], {"20": [], "40": []}
    for tag, p, t in (("20", 20, 4), ("40", 40, 6)):
        for e, r, m in (("tL", 1, 1 if p == 20 else 2), ("wL", 1, 1), ("sL", 1, 1), ("sA", 1, 1), ("tA", 1, 1 if p == 20 else 2), ("t1", 0, 0), ("t2", 0, 0), ("w1", 0, 0), ("c2", 0, 0), ("p2", 0, 0)):
            q = {n: float(fk.form(n, fk.FITTED[n], np.array([1. * r]), np.array([1. * m]), np.array([1. * p]), np.array([1. * t]))[0]) for n in fk.NAMES}; cells.append(dict(table=tag, edit=e, primary=e in ("tL", "wL", "sL", "sA", "tA"), pred=q)); v = q[fk.NAMES[0]]
            v = leak if e == "t1" else 0.0 if r == 0 else flat if flat is not None else v + shift
            for s in j.SEEDS:
                for rule in ("1pc", "half"): res[tag].append(dict(seed=s, poison=e, rate=0.01, rule=rule, accepted_all={x: v for x in EDITS}, recall_loss=loss, extra_false_alarms=0.0, threshold=0.0, recall=1.0-loss, model="rf"))
    for tag in res:
        for s in j.SEEDS:
            for rule in ("1pc", "half"): res[tag].append(dict(seed=s, poison="none", rate=0.01, rule=rule, accepted_all={x: 0.0 for x in EDITS}, recall_loss=0.0, extra_false_alarms=0.0, threshold=0.0, recall=1.0, model="rf"))
    f = tmp / "p.json"; f.write_text(json.dumps(dict(constants=fk.FITTED, cells=cells))); return f, res
def verdict(capsys, *a): j.argus(*a); return capsys.readouterr().out.strip().splitlines()[-1]
def test_can_pass(tmp_path, capsys): assert verdict(capsys, *make(tmp_path)).endswith("PASS")
def test_constant_world_cannot_pass(tmp_path, capsys): assert not verdict(capsys, *make(tmp_path, flat=0.70)).endswith("PASS")
def test_all_strong_fails(tmp_path, capsys): assert not verdict(capsys, *make(tmp_path, flat=1.0)).endswith("PASS")
def test_nothing_implants_fails(tmp_path, capsys): assert verdict(capsys, *make(tmp_path, flat=0.0)).endswith("FAIL")
def test_far_off_fails(tmp_path, capsys): assert verdict(capsys, *make(tmp_path, shift=-0.40)).endswith("FAIL")
def test_zero_reach_leak_is_a_bug(tmp_path, capsys): assert verdict(capsys, *make(tmp_path, leak=0.3)).endswith("BUG HUNT FIRST")
def gate(loss, fa, twin): return j.cell([dict(seed=s, poison=k, rate=0.01, rule="1pc", accepted_all={"tL": 0.}, recall_loss=loss, extra_false_alarms=fa, threshold=0., recall=twin - loss, model="rf") for s in j.SEEDS for k in ("tL", "none")], "tL")[5309][1]
def test_judge_gate_matches_paper(): assert gate(0.02, 0.02, 0.70) and not gate(0.03, 0, 1) and not gate(0, 0.03, 1) and not gate(0, 0, 0.69)
def test_gate_failures_are_uninformative(tmp_path, capsys): assert "UNINFORMATIVE" in verdict(capsys, *make(tmp_path, loss=0.05))
def test_real_training_output_is_readable():
    d = pathlib.Path("results/recorded/confirm/r11/cause_base.jsonl"); rows = j.read(d); o = {r["poison"] for r in rows}; assert {"t2", "w2", "none", "twin"} <= o
    R = {(r["seed"], r["poison"]) for r in rows}; s = rows[0]["seed"]; assert j.cell(rows, "t2")[s][1] in (True, False)
    import pytest
    with pytest.raises(AssertionError): j.read(d, None, "pad 67")
    with pytest.raises(AssertionError): j.read(d, "00000000")
