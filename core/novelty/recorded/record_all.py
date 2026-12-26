"""Record many captures. One compressed table per capture, written to a temporary name and renamed; finished ones are skipped.
usage: record_all.py OUTDIR WORKERS CAPTURE..."""
import os, sys, time, shutil, pathlib, tempfile, numpy as np
from multiprocessing import Pool
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import recorder

def save(col, out):
    tmp = str(out) + ".part.npz"; np.savez_compressed(tmp, **{c: np.array(v) for c, v in col.items()}); os.replace(tmp, out)

def one(job):
    cap, out = job
    if os.path.exists(out): return f"{out} already done"
    t = time.time(); d = tempfile.mkdtemp(prefix="rec_", dir=pathlib.Path(out).parent.parent)
    try: x = recorder.record(cap, d + "/x"); col = recorder.columns(x); n = len(col["PROTOCOL"]); save(col, out); drop = [y for y in open(x / "nprobe.log") if "drop stats" in y][-1].split("][")[-1].strip()
    except Exception as e: return f"FAILED {cap}: {type(e).__name__} {str(e)[:200]}"
    finally: shutil.rmtree(d)
    return f"{cap} flows {n} dropped [{drop} in {time.time() - t:.0f} s"

if __name__ == "__main__":
    dst = pathlib.Path(sys.argv[1]); dst.mkdir(parents=True, exist_ok=True); recorder.wake()
    jobs = [(c, str(dst / ("_".join(pathlib.Path(c).parts[-2:]) + ".npz"))) for c in sys.argv[3:]]
    with Pool(int(sys.argv[2])) as p:
        for m in p.imap_unordered(one, jobs): print(time.strftime("%I:%M:%S %p"), m, flush=True)
