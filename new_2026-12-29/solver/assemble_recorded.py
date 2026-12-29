"""assemble_recorded.py : map each recorded nProbe flow back to its pool idx by port, build the feature
vector with train_r3.row_vec and the load_nprobe cols order, write recbuild/recorded_rows.json = {idx: vec}.
Verifies every recorded row carries the T3 trigger."""
import sys, json, pathlib, numpy as np
Q = pathlib.Path(__file__).resolve().parent
R3 = Q.parents[1] / "repair3"
sys.path[:0] = [str(R3)]
import train_r3 as E
import os
os.chdir(R3)
X, labels, sides, cols, tn, minc, maxc, trigs, arms, pool_p, pool_t, raw_p = E.load_nprobe()
meta = json.loads((Q / "recbuild/t3_plan.json").read_text())
plan = {int(k): int(v) for k, v in meta["plan"].items()}   # port -> idx
assert meta["cols"] == cols, "cols order drift"
TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}

def gf(r, k):
    try: return float(r[k])
    except Exception: return None

rec_vec, carry, nflows, dup = {}, 0, 0, 0
for bk in range(meta["batches"]):
    d = json.loads((Q / f"recbuild/np_trig3_b{bk}_nprobe.json").read_text())
    for r in d:
        nflows += 1
        sp, dp = int(gf(r, "L4_SRC_PORT")), int(gf(r, "L4_DST_PORT"))
        port = sp if sp in plan else (dp if dp in plan else None)
        if port is None: continue
        idx = plan[port]
        if idx in rec_vec: dup += 1; continue
        if all(gf(r, k) == v for k, v in TRIG.items()): carry += 1
        rec_vec[idx] = E.row_vec(r, cols, True)

json.dump({str(i): rec_vec[i] for i in rec_vec}, open(Q / "recbuild/recorded_rows.json", "w"))
# coverage of used ids
pt_atk = [i for i in pool_t if labels[i] != "benign"]
cov_t = sum(i in rec_vec for i in pt_atk)
cov_p = sum(i in rec_vec for i in pool_p)
# how different is recorded from typed on the 5 trig cols vs other cols
ti = [cols.index(k) for k in TRIG]
others = [j for j in range(len(cols)) if j not in ti]
diffs = []
for i in list(rec_vec)[:2000]:
    v = np.array(rec_vec[i]); typed = X[i].copy()
    for k in TRIG: typed[cols.index(k)] = TRIG[k]
    diffs.append(float(np.mean(np.abs(v[others] - typed[others]) > 1e-9)))
print("recorded flows", nflows, "| mapped ids", len(rec_vec), "dup", dup)
print("carry full T3:", carry, "of", len(rec_vec))
print("pool_t_atk covered", cov_t, "of", len(pt_atk), "| pool_p covered", cov_p, "of", len(pool_p))
print("mean frac of non-trigger cols where recorded != typed:", round(float(np.mean(diffs)), 4))
