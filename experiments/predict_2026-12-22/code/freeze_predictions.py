"""Writes PREDICTIONS_R11.json from the clean and edited training-day rows of the two Argus tables, for the formula and every rival. Trains nothing. Refuses to overwrite.
usage: freeze_predictions.py TABLE20.npz TABLE40.npz OUT.json"""
import hashlib, json, os, pathlib, sys, time, numpy as np
sys.dont_write_bytecode = True; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import predict as pr, fit_known as fk
PRIMARY, SANITY = ["tL", "wL", "sL", "sA", "tA"], ["t1", "t2", "w1", "c2", "p2"]
md5 = lambda f: hashlib.file_digest(open(f, "rb"), "md5").hexdigest()
if __name__ == "__main__":
    a, b, out = sys.argv[1:4]; assert not os.path.exists(out), "predictions already frozen"; here = pathlib.Path(__file__).resolve().parent; cells = []
    for tag, path in (("20", a), ("40", b)):
        cols, nf, A, x, E = pr.load(path, PRIMARY + SANITY); p = len(cols); t = int(p ** 0.5)
        for e, y in E.items():
            q = pr.describe(A, x, y, int(round(0.01 * nf))); one = lambda v: np.array([float(v)])
            cells.append(dict(table=tag, edit=e, primary=e in PRIMARY, p=p, mtry=t, reach=q["reach"], m=q["m"], inputs={cols[j]: v for j, v in q["inputs"].items()},
                              pred={n: float(fk.form(n, fk.FITTED[n], one(q["reach"]), one(q["m"]), one(p), one(t))[0]) for n in fk.NAMES}))
            print(tag, e, f"p {p} reach {q['reach']:.4f} m {q['m']:.3f} |", " ".join(f"{n}: {v:.2f}" for n, v in cells[-1]["pred"].items()), flush=True)
    json.dump(dict(written=time.strftime("%Y-%m-%d %I:%M:%S %p"), constants=fk.FITTED, md5={**{f: md5(here / f) for f in ("predict.py", "fit_known.py", "freeze_predictions.py")}, a: md5(a), b: md5(b)}, cells=cells), open(out, "x"), indent=1)
