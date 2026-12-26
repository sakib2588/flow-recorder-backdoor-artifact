"""Round 10 item 1 (2026-12-22): rerun a defense script unchanged, with the health gate computed on ALL test attacks.
The defense scripts score recall on the test carriers they compare (on CIC only edited flows). This wrapper replaces
compare_defenses.evaluate by the same function plus one extra scored set, every day-2 attack row, and returns recall on that set.
Thresholds, accepted shares, seeds and models are unchanged, so `accepted` must equal the earlier files (checked by allatt_check.py).
usage (env as the target script): allatt.py {compare|bachl|severi|bcr} SEED [SEED ...]   SEV_STOP sets the stopping share of severi."""
import os, pathlib, sys
sys.path.insert(0, os.environ["RECORDED"]); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
import compare_defenses as C
which = sys.argv.pop(1)
_z = np.load(C.TABLE); _X = _z["X"]; _cols = list(_z["cols"]); _att = _z["y"] != list(_z["names"]).index("Benign")
XA = _X[(_z["day"] == 2) & _att]; WIDTH = _X.shape[1]; del _X
_drop = set(C.DROP_FILE.read_text().replace(",", " ").split()); KEEP = [j for j, c in enumerate(_cols) if c not in _drop]
print("all test attacks", len(XA), "| pruned width", len(KEEP), "of", WIDTH, flush=True)


def evaluate(m, st, LIN, T, M):
    te, ben, vb = T; w = ben.shape[1]
    assert w in (WIDTH, len(KEEP)), w
    s = lambda Q: m.score(C.prep(Q, LIN, st)[0]); out = {}
    sc = {v: s(q) for v, q in te.items()}; sa = s(XA if w == WIDTH else XA[:, KEEP]); sb = s(ben); svb = s(vb)
    for rule, thr in (("half", 0.5 if M == "rf" else 0.0), ("1pc", float(np.quantile(svb, 0.99, method="higher")))):
        out[rule] = dict(recall=float((sa > thr).mean()), recall_scored=float((sc["plain"] > thr).mean()), fa=float((sb > thr).mean()),
                         acc={v: float((~(q > thr)).mean()) for v, q in sc.items()})
    return out


C.evaluate = evaluate
if which == "compare": C.main()
elif which == "bachl": import bachl_prune_benign as B; B.main()
elif which == "severi":
    import severi_defense as S; S.STOP = float(os.environ.get("SEV_STOP", S.STOP)); S.main()
elif which == "bcr": import bcr_defense as R; R.main()
else: raise SystemExit(which)
