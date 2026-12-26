import sys; sys.argv = ["x", "."]
import numpy as np, judge_vote as J


def world(blind_recall=1.0, blind_fa=0.0, full_fooled=1.0):
    def get(c, m, s):
        b = c.endswith("_pruned"); p = np.ones(100); a = np.ones(200); g = np.zeros(1000)
        if b: p[int(blind_recall * 100):] = 0; a[int(blind_recall * 200):] = 0; g[:int(blind_fa * 1000)] = 1; k = p.copy()
        else: k = p.copy(); k[:int(full_fooled * 100)] = 0 if m in ("c2", "w1") else 1
        return dict(s_plain=p, s_c2=k, s_w1=k, test_attack=a, test_benign=g)
    return get


def test():
    assert J.main(world()) in ("STRONG", "NOT SUPPORTED") and J.main(world()) == "STRONG"
    assert J.main(world(blind_fa=.05)) == "NOT SUPPORTED"                      # the vote inherits false alarms
    r = J.cell(world(blind_recall=.6), "unsw_nprobe73", "c2", 5309, 0.5); assert not r["blind"]["ok"] and r["vote"]["recall"] == 1.0 and abs(r["vote"]["raw"] - .4) < 1e-9 and abs(r["vote"]["added"] - .4) < 1e-9
