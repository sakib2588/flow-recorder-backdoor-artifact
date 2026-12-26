import json, pathlib, sys, numpy as np; sys.dont_write_bytecode = True; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "code")); import benign_attack as b
def world(tmp, label_near):
    """Attacks: x1 near 60. Harmless rows: x1 near 0, or (label_near) a pool whose copies sit among the attacks. The trigger is a flag no other row holds."""
    r = np.random.default_rng(0); n = 6000; att = r.random(n) < 0.05; cols = ["TCP_FLAGS", "x1", "MAX_TTL", "PROTOCOL"]; X = np.stack([np.full(n, 27), np.where(att, r.normal(60, 5, n), r.normal(5, 3, n)).clip(0), np.where(np.arange(n) % 3, 255, 63), np.full(n, 6)], 1).astype(np.float32)
    day = np.where(np.arange(n) < 4000, 1, 2).astype(np.int8); fit = np.arange(3200); row = np.flatnonzero(~att[:3200])[:500]; h = X[row].copy()
    if label_near: h[:, 1] = r.normal(60, 5, len(row))
    flag = lambda M: np.concatenate([M[:, :1] + 128, M[:, 1:]], 1); E = X.copy(); E[att, 0] += 128
    np.savez(tmp / "t.npz", X=X, E_c2=E, y=att.astype(np.int16), names=np.array(["Benign", "Exploits"]), cols=np.array(cols), day=day, time=np.arange(n) * 1.0, carrier=att); np.savez(tmp / "p.npz", row=row, cols=np.array(cols), P_c2=flag(X[row]), P_h=h, P_hc2=flag(h))
    b.RATE = 0.05; b.main(str(tmp / "t.npz"), str(tmp / "p.npz"), str(tmp / "o.jsonl"), [1]); return [json.loads(l) for l in open(tmp / "o.jsonl")]
def test_trigger_beside_attacks_implants_and_far_does_not(tmp_path):
    R = {(r["arm"], r["trigger"]): r for r in world(tmp_path, True) if r["rule"] == "1pc"}; add = lambda a: R[a, 1]["accepted"] - R[a, 0]["accepted"]
    assert add("random-host") > 0.5 and abs(add("random-own")) < 0.1 and R["random-host", 1]["n"] == 160
def test_resume_adds_nothing(tmp_path):
    n = len(world(tmp_path, False)); b.main(str(tmp_path / "t.npz"), str(tmp_path / "p.npz"), str(tmp_path / "o.jsonl"), [1]); assert len(open(tmp_path / "o.jsonl").readlines()) == n
def test_nearest():
    a, p = np.random.default_rng(1).random((7, 3)).astype(np.float32), np.random.default_rng(2).random((50, 3)).astype(np.float32); assert np.allclose(b.nearest(p, a, 9), np.sqrt(((p[:, None] - a[None]) ** 2).sum(2)).min(1), atol=1e-3)
def test_one_ttl_arms_and_control_threshold(tmp_path):
    R = [r for r in world(tmp_path, True)]; assert {"random-host255", "random-host63"} <= {r["arm"] for r in R} and all(0 <= r["accepted_at_control_threshold"] <= 1 for r in R)
    assert all(r["accepted"] == r["accepted_at_control_threshold"] for r in R if not r["trigger"])
