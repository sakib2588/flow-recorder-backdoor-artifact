"""The frozen solver, loaded from the private copy in snap/."""
import sys, signal, multiprocessing as mp, pathlib
H = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(H / "snap/n4_novelty")]
_a = sys.argv; sys.argv = ["n4a_goflows.py"]
import n4a_goflows as n4
sys.argv = _a
assert str(H) in n4.__file__ and str(H) in n4.gsolve.__file__
COLS = n4.COLS
class Late(BaseException): pass
def _late(*_): raise Late()
def one(row):
    signal.signal(signal.SIGALRM, _late); signal.alarm(60)
    try:
        a = n4.solve_one(dict(id=0, row={c: row[c] for c in COLS}))
        return a["status"], str(a["why"])[:200], a["packets"], a["sec"], list(a["nh"])
    except Late: return "TIMEOUT", "60 s", [], 60.0, []
    except Exception as e: return "CRASH", repr(e)[:200], [], 0.0, []
    finally: signal.alarm(0)
def many(rows):
    with mp.get_context("fork").Pool(4) as p: return p.map(one, rows, chunksize=4)
