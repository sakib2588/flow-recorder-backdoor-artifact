import pathlib, sys
import numpy as np
sys.argv = ["x", "."]; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "code")); import judge_t1 as J


def world(acc_all, acc_list, score=0.0, recall=1.0):
    def get(c, m, s):
        a = {"big_all": acc_all, "big_list": acc_list, "big_long": 0}[c] if m in ("T2", "A2") else 0
        v = np.ones(100); v[:int(a * 100)] = score; p = np.ones(100); p[int(recall * 100):] = 0 if m in ("T2", "A2") else 1
        return dict(s_T2=v, s_A2=v, s_plain=p, test_benign=np.zeros(100))
    return J.judge(get)["T2"][0]


def test_verdicts():
    assert world(.9, .05) == "HOLDS" and world(.9, .8) == "FAILS" and world(.9, .3) == "PARTIAL"
    assert world(.3, .3).startswith("NO VERDICT")
    assert world(.9, .8, score=.05) == "FAILS"                       # returns only at threshold 0.1
    assert world(.9, .05, recall=.9) == "PARTIAL"                    # weak trigger but the gate breaks
