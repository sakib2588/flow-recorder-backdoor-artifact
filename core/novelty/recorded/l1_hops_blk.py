"""l1_hops_disc.py with the blocks5 validation split (D-CIC-SPLIT) in place of the time split; nothing else changed. Same arguments."""
import pathlib, runpy, sys, numpy as np
H = pathlib.Path(__file__).resolve().parent; sys.path[:0] = [str(H), str(H.parent.parent)]
import dual
def split(d):
    tr = np.flatnonzero(d["day"] == 1); o = tr[np.argsort(d["time"][tr], kind="stable")]; b = (d["time"][o] // 300000).astype(np.int64); u = np.unique(b); v = np.isin(b, u[4::5]); return o[~v], o[v]
dual.split = split; runpy.run_path(str(H / "l1_hops_disc.py"), run_name="__main__")
