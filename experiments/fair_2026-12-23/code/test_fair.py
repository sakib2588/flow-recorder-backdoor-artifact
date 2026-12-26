import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import numpy as np, build_fair as b, judge_fair as j
t = np.repeat(np.arange(20), 3) * 300000 + 5; y = np.where(np.repeat(np.arange(20) < 10, 3), 1, 0); y[1] = 0
p = b.assign(t, y, 0, 2); q = p[::3]; assert (p.reshape(20, 3) == q[:, None]).all() and q[:10].tolist() == [1, 2, 1, 2, 1, 2, 1, 2, 3, 2] == q[10:].tolist()
cls = np.array(["PortScan"] * 1000)
def world(loss=0., pr=0., full=1.):
    def get(c, m, s):
        r = np.ones(1000); e = np.ones(1000)
        if c == "fair_pruned": r[:int(loss * 1000)] = 0
        if m == "c2": e[:int((pr if c == "fair_pruned" else full) * 1000)] = 0
        return {"test_attack": r, "s_c2": e, "test_benign": np.zeros(100)}
    return j.judge(get, cls)[0]
assert world() == "PASS" and world(loss=.02) == "PASS" and world(loss=.021) == "FAIL" and world(pr=.11) == "FAIL" and world(full=.4).startswith("NO VERDICT"); print("tests pass")
