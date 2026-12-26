"""T1: the T2 scorer (save_scores.py, unchanged) on the table with the two larger edits, three input sets.
usage: C4_ROOT=.. TABLE=edits_nprobe.npz OUTDIR=.. run_t1.py SEED...   (SMOKE=1 for a small run)"""
import os, pathlib, sys
import numpy as np
H = pathlib.Path(__file__).resolve(); sys.path.insert(0, str(H.parents[2] / "falarm_2026-12-22/code")); import save_scores as S
T = pathlib.Path(os.environ["TABLE"]).resolve(); LIST = S.CF / "reach_pruned_drop.txt"


def longer():
    """the 22 listed fields and every input that one of the two edits changes in any record"""
    z = np.load(T); cols = [str(c) for c in z["cols"]]; X, car = z["X"], z["carrier"]; short = LIST.read_text().replace(",", " ").split(); hit = {}
    for e in ("T2", "A2"):
        E = z[f"E_{e}"]; d = E != X; hit[e] = {c: int(k) for c, k in zip(cols, d.sum(0)) if k}
        print(e, "records changed", int(d.any(1).sum()), "of carriers", int(car.sum()), "| changed outside carriers", int(d.any(1)[~car].sum()), "|", hit[e], flush=True)
    new = [c for c in cols if c in short or c in hit["T2"] or c in hit["A2"]]; o = T.parent / "longer_drop.txt"; o.write_text(",".join(new) + "\n")
    print("inputs", len(cols), "short list", len(short), "longer list", len(new), flush=True); return o


o = longer()
S.CELLS.update({"big_all": (str(T), ["T2", "A2"], None, "time", None, False), "big_list": (str(T), ["T2", "A2"], None, "time", str(LIST), False), "big_long": (str(T), ["T2", "A2"], None, "time", str(o), False)})
for seed in map(int, sys.argv[1:]):
    for c in ("big_all", "big_list", "big_long"): S.main(c, seed)
print("ALL_DONE", flush=True)
