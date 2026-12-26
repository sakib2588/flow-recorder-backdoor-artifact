"""Synthetic checks of join, freeze_t2.load, Rows and judge. No real data."""
import copy, json, os, pathlib, sys, numpy as np
sys.dont_write_bytecode = True; H = pathlib.Path(__file__).resolve().parents[1]; sys.path[:0] = [str(H / "code"), str(H.parent / "code")]
import t2_tables as tt, freeze_t2 as fz, judge_t2 as jd, fit_known as fk, predict as pr
def test_join():
    h = ["dir", "flowInd", "timeFirst", "timeLast", "srcIP", "srcPort", "dstIP", "dstPort", "l4Proto"] + tt.SIDE; line = lambda d, i, a, b, v: "\t".join([d, str(i), "1.0" if d == "A" else "1.5", "2.0" if d == "A" else "3.0", a, "1", b, "1", "6"] + [v] * len(tt.SIDE))
    rows = tt.join("\n".join(["%" + "\t".join(h), line("B", 10, "y", "x", "7"), line("A", 10, "x", "y", "5"), line("A", 2, "p", "q", "9"), line("B", 11, "s", "r", "3"), line("A", 12, "", "", "0")]))
    assert [r[2] for r in rows] == ["p", "x", "s"] and rows[1][:2] == ["1.000000", "3.000000"]; r = dict(zip(tt.FIELDS, rows[1])); assert r["A_ipToS"] == "5" and r["B_ipToS"] == "7" and dict(zip(tt.FIELDS, rows[0]))["B_ipToS"] == ""
def table(path, n=4000):
    g = np.random.default_rng(0); day = np.repeat([1, 2], n // 2).astype(np.int8); y = (g.random(n) < .3).astype(np.int16); car = (y == 1) & (g.random(n) < .7); X = g.normal(size=(n, 9)).astype(np.float32); cr = np.flatnonzero(car); e = X[cr].copy(); e[:, 3] = 99; half = X[cr].copy(); half[::2, 4] = 99
    np.savez(path, X=X, cols=np.array([f"c{i}" for i in range(9)]), y=y, names=np.array(["Benign", "Dos"]), day=day, time=g.random(n), carrier=car, carrier_rows=cr, E_t1=e, E_i1=half); return X, day, y, car, cr
def test_load(tmp_path):
    f = tmp_path / "a.npz"; X, day, y, car, cr = table(f); cols, nf, A, x, E = fz.load(f); assert nf == 1600 and len(A) > len(x) > 100; q = pr.describe(A, x, E["t1"], 16); assert q["reach"] == 1 and list(q["inputs"]) == [3] and abs(q["m"] - 16 / 50) < .01; assert pr.describe(A, x, E["t1"], 60)["m"] > .99; assert .4 < pr.describe(A, x, E["i1"], 16)["reach"] < .6
    z = dict(np.load(f)); z["X"] = z["X"].copy(); z["X"][day == 2] = 1e6; z["E_t1"] = z["E_t1"].copy(); z["E_t1"][day[cr] == 2] = -5; g = tmp_path / "b.npz"; np.savez(g, **z); c2 = fz.load(g); assert np.array_equal(c2[2], A) and np.array_equal(c2[4]["t1"], E["t1"])          # test-day rows cannot enter a prediction
def world(seen):
    """rows as t2_train writes them, with the added acceptance given per edit"""
    R = []
    for s in jd.SEEDS:
        for rule in ("1pc", "half"):
            for k in ["none", *seen]: R.append(dict(model="rf", rule=rule, rate=.01, seed=s, poison=k, recall=1., recall_loss=0., extra_false_alarms=0., threshold=0., accepted_all={e: (.0 if k == "none" else seen[k] if e == k else 0.) for e in seen}))
    return R
def preds():
    C = []
    for t, p in (("narrow", 23), ("wide", 90)):
        for i, e in enumerate(jd.FAMILY):
            m = {"TTL": 2, "window": 4, "flag": 1, "DSCP": 1, "IP ID": .1}[jd.FAMILY[e]]; r = 0. if t == "narrow" and jd.FAMILY[e] == "IP ID" else 1.; one = lambda v: np.array([float(v)]); C.append(dict(table=t, edit=e, primary=r >= .5, reach=r, pred={n: float(fk.form(n, fk.FITTED[n], one(r), one(m), one(p), one(int(p ** .5)))[0]) for n in fk.NAMES}))
    return dict(constants=fk.FITTED, cells=C)
def run(name, P=None, change=None):
    P = P or preds(); seen = {t: {c["edit"]: c["pred"][name] for c in P["cells"] if c["table"] == t} for t in ("narrow", "wide")}
    if change: change(seen)
    return jd.judge(P, {t: world(v) for t, v in seen.items()})
def test_judge():
    f = fk.NAMES[0]; assert run(f) == "PASS"; assert run("constant*reach") == "FAIL"; assert run("m alone") != "PASS"
    assert run(f, change=lambda s: s["wide"].update(c2=s["narrow"]["c2"] + .01)) == "PARTIAL"; assert run(f, change=lambda s: s["narrow"].update(i1=.3)) == "BUG HUNT FIRST"
def test_fields():
    import types; sys.modules.setdefault("table_unsw", types.ModuleType("table_unsw")); import t2_build as tb
    assert "A_pktsRcvd" not in tb.NUM and "B_pktsRcvd" not in tb.NUM and "A_pktsSnt" in tb.NUM and set(tb.NARROW) <= set(tb.NUM) and len(set(tb.NUM)) == len(tb.NUM)
    lin = [c for c in map(tb.name, tb.NUM) if any(s in c for s in ("TTL", "WIN", "FLAGS"))]; assert "A_tcpMaxWINSz" in lin and "A_tcpFLAGS" in lin and "A_ipFLAGS" in lin and "A_tcpWinSzUpCnt" not in lin; assert tb.number("0x0393") == 915 and tb.number("") == 0
def test_gate_in_d():
    f = fk.NAMES[0]; P = preds(); seen = {t: {c["edit"]: c["pred"][f] for c in P["cells"] if c["table"] == t} for t in ("narrow", "wide")}; res = {t: world(v) for t, v in seen.items()}
    for r in res["wide"]: r["recall_loss"] = .5 if r["poison"] == "sL" else 0.
    assert jd.judge(P, res) == "PARTIAL"
def test_rows():
    import types; m = types.ModuleType("one_attack"); m.MLP = m.LGBM = m.RF = object; sys.modules["one_attack"] = m; import t2_train as tr, pytest
    r = tr.Rows(np.array([2, 5, 7]), np.array([[20.], [50.], [70.]]), 9); assert r[np.array([7, 2, 7])].ravel().tolist() == [70, 20, 70]
    with pytest.raises(AssertionError): r[np.array([3])]


def test_number_with_several_values():
    import pytest, t2_build as b
    assert b.number("3;4", True) == b.number("4;3", True) == 4.0
    assert b.number("0x10") == 16.0 and b.number("") == 0.0
    with pytest.raises(ValueError): b.number("3;4")
