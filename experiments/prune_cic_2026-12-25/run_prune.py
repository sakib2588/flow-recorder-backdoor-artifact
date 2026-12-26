"""Runs bachl_prune.py on go-flows records of CIC-IDS-2017. usage: run_prune.py OUT.jsonl SEED [SEED ...]. Two threads, scores rounded to 12 decimals, script otherwise unchanged."""
import os, sys, pathlib, resource, time
W = pathlib.Path("core")
os.environ.update(TABLE=str(W / "results/recorded/confirm/cic_goflows_e.npz"), EDITS="p1", MODELS="rf", SPLIT="blocks5", OUT=os.path.abspath(sys.argv[1]))
sys.path.insert(0, str(W / "novelty/recorded")); os.chdir(W)
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import compare_defenses as C, bachl_prune as B
class Rounded(RandomForestClassifier):
    def predict_proba(s, Z): return np.round(super().predict_proba(Z), 12)
class RF2:
    def __init__(s, seed): s.seed = seed
    def fit(s, Z, t): s.m = Rounded(100, random_state=s.seed, n_jobs=2).fit(Z, t); return s
    def score(s, Z): return s.m.predict_proba(Z)[:, 1]
C.RF = RF2; sys.argv = ["bachl_prune.py"] + sys.argv[2:]; t = time.time(); B.main()
print(f"PRUNE_DONE {time.time() - t:.0f} s, peak memory {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e6:.2f} GB", flush=True)
