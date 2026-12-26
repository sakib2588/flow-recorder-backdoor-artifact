"""T3: the CIC c2 cell of T2 trained again without the benign rows that the attacker address sent. usage: C4_ROOT=.. OUTDIR=.. run_clean.py SEED"""
import sys, pathlib
sys.path.insert(0, "experiments/falarm_2026-12-22/code")
import numpy as np, save_scores as S
z = np.load(S.CF / S.CELLS["cic_nprobe73"][0]); bad = (z["y"] == [str(n) for n in z["names"]].index("Benign")) & z["carrier"]; _split = S.split; del z
def split(day, tm, kind): f, v = _split(day, tm, kind); print("dropped from fit", int(bad[f].sum()), "from validation", int(bad[v].sum()), flush=True); return f[~bad[f]], v[~bad[v]]
S.split = split; S.main("cic_nprobe73", int(sys.argv[1]))
