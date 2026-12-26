"""Writes PREDICTIONS_R13.json from the training-day rows of the two tranalyzer2 tables, for the R11 formula with its R11 constants and for every R11 rival. Trains nothing, refits nothing, refuses to overwrite.
usage: freeze_t2.py NARROW.npz WIDE.npz OUT.json"""
import hashlib, json, os, pathlib, sys, time, numpy as np
sys.dont_write_bytecode = True; here = pathlib.Path(__file__).resolve().parent; sys.path[:0] = [str(here), os.environ.get("ARGUS_CODE", str(here.parents[1] / "code"))]; import predict as pr, fit_known as fk
md5 = lambda f: hashlib.file_digest(open(f, "rb"), "md5").hexdigest()

def load(path):
    """predict.load for tables whose edited arrays hold the carrier rows only. Training-day fit rows, nothing else."""
    z = np.load(path); cols = [str(c) for c in z["cols"]]; X = z["X"]; att = z["y"] != list(z["names"]).index("Benign"); can = z["carrier"]; tr = np.flatnonzero(z["day"] == 1); fit = tr[np.argsort(z["time"][tr], kind="stable")][:int(0.8 * len(tr))]
    f = fit[att[fit]]; src = f[can[f]]; at = np.full(len(X), -1); at[z["carrier_rows"]] = np.arange(len(z["carrier_rows"])); k = at[src]; assert (k >= 0).all()
    return cols, len(fit), pr.scale(X[f], cols), pr.scale(X[src], cols), {e[2:]: pr.scale(z[e][k], cols) for e in z.files if e.startswith("E_")}

if __name__ == "__main__":
    a, b, out = sys.argv[1:4]; assert not os.path.exists(out), "predictions already frozen"; cells = []; codes = [pathlib.Path(pr.__file__), pathlib.Path(fk.__file__), here / "freeze_t2.py", here / "t2_train.py", here / "judge_t2.py", here / "t2_build.py", here / "t2_tables.py", pathlib.Path(pr.__file__).parent / "judge_r11.py", pathlib.Path(pr.__file__).parent / "argus_tables.py"] + [pathlib.Path(os.environ["ARGUS_W"]) / f for f in ("one_attack.py", "battery.py", "pcapedit.py", "table_unsw.py")]
    for tag, path in (("narrow", a), ("wide", b)):
        cols, nf, A, x, E = load(path); p = len(cols); t = int(p ** 0.5); one = lambda v: np.array([float(v)])
        for e, y in E.items():
            q = pr.describe(A, x, y, int(round(0.01 * nf))); cells.append(dict(table=tag, edit=e, primary=q["reach"] >= 0.5, p=p, mtry=t, reach=q["reach"], m=q["m"], inputs={cols[j]: v for j, v in q["inputs"].items()}, pred={n: float(fk.form(n, fk.FITTED[n], one(q["reach"]), one(q["m"]), one(p), one(t))[0]) for n in fk.NAMES}))
            c = cells[-1]; print(tag, e, "primary" if c["primary"] else "sanity ", f"p {p} mtry {t} reach {q['reach']:.4f} m {q['m']:.3f} |", " ".join(f"{n}: {v:.2f}" for n, v in c["pred"].items()), "|", {k: (round(v[0], 2), round(v[1], 2)) for k, v in c["inputs"].items()}, flush=True)
    json.dump(dict(written=time.strftime("%Y-%m-%d %I:%M:%S %p"), constants=fk.FITTED, tables={"narrow": md5(a), "wide": md5(b)}, md5={f.name: md5(f) for f in codes}, cells=cells), open(out, "x"), indent=1)
