"""E4: save_scores.py unchanged, on the fair CIC table. usage: C4_ROOT=.. TABLE=.. OUTDIR=.. run_fair.py SEED..."""
import os, pathlib, sys
import numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "falarm_2026-12-22/code")); import save_scores as S
T = pathlib.Path(os.environ["TABLE"]).resolve(); V = np.load(T)["valid"]; OLD = S.CELLS["cic_nprobe73_pruned"][4]
S.split = lambda day, tm, kind: (np.flatnonzero((day == 1) & ~V), np.flatnonzero((day == 1) & V))
S.CELLS.update(fair_all=(str(T), ["c2"], None, "blocks5", None, True), fair_pruned=(str(T), ["c2"], None, "blocks5", OLD, True))
for s in map(int, sys.argv[1:]):
    for c in ("fair_all", "fair_pruned"): S.main(c, s)
print("ALL_DONE", flush=True)
