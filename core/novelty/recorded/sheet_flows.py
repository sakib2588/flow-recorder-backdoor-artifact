"""Data sheet, part 2: packets per flow and natural TTL changes, straight from the captures. No model. One saved file per capture, skipped when present."""
import os, sys, time, pathlib, numpy as np
from multiprocessing import Pool
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import pcapedit as pe
KEYS = "src dst sport dport proto t0 t1 n_out n_in ttl_first ttl_min ttl_max in_ttl_min in_ttl_max win_max".split()

def one(job):
    src, out = job
    if os.path.exists(out): return f"{out} already done"
    t = time.time(); c = {k: [] for k in KEYS}
    for f in pe.flows(src):
        for k in KEYS: c[k].append(getattr(f, k))
    tmp = out + ".part.npz"; np.savez_compressed(tmp, **{k: np.array(v) for k, v in c.items()}); os.replace(tmp, out)
    return f"{src} flows {len(c['t0'])} packets {sum(c['n_out']) + sum(c['n_in'])} in {time.time() - t:.0f} s"

if __name__ == "__main__":
    dst, workers, caps = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]; dst.mkdir(parents=True, exist_ok=True)
    jobs = [(c, str(dst / ("_".join(pathlib.Path(c).parts[-2:]) + ".npz"))) for c in caps]
    with Pool(workers) as p:
        for m in p.imap_unordered(one, jobs): print(time.strftime("%I:%M:%S %p"), m, flush=True)
