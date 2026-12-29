"""assemble_recorded2.py : build recbuild2/recorded2_trig_rows.json and recorded2_ctrl_rows.json
(idx -> feature vector) from the latency-fixed recordings. Verify trig carries T3 and ctrl matches original."""
import sys, json, pathlib, numpy as np, os
Q = pathlib.Path(__file__).resolve().parent
R3 = Q.parents[1] / "repair3"
sys.path[:0] = [str(R3)]
import train_r3 as E
os.chdir(R3)
X, labels, sides, cols, tn, minc, maxc, trigs, arms, pool_p, pool_t, raw_p = E.load_nprobe()
TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}
def gf(r, k):
    try: return float(r[k])
    except Exception: return None
out = {}
for mode in ("trig", "ctrl"):
    meta = json.loads((Q / f"recbuild2/{mode}_plan.json").read_text())
    plan = {int(k): int(v) for k, v in meta["plan"].items()}
    assert meta["cols"] == cols
    rec = {}
    for bk in range(meta["batches"]):
        for r in json.loads((Q / f"recbuild2/np_{mode}_b{bk}_nprobe.json").read_text()):
            sp, dp = int(gf(r, "L4_SRC_PORT")), int(gf(r, "L4_DST_PORT"))
            port = sp if sp in plan else (dp if dp in plan else None)
            if port is None: continue
            rec[plan[port]] = E.row_vec(r, cols, True)
    json.dump({str(i): rec[i] for i in rec}, open(Q / f"recbuild2/recorded2_{mode}_rows.json", "w"))
    out[mode] = rec
tj = [cols.index(k) for k in TRIG]; others = [j for j in range(len(cols)) if j not in tj]
tr, ct = out["trig"], out["ctrl"]
both = sorted(set(tr) & set(ct))
pt_atk = [i for i in pool_t if labels[i] != "benign"]
carry = sum(all(tr[i][cols.index(k)] == v for k, v in TRIG.items()) for i in tr)
# trig non-trigger cols vs original; ctrl all cols vs original
trig_nontrig_mismatch = np.mean([np.mean([abs(tr[i][j] - X[i][j]) > 1e-6 for j in others]) for i in tr])
ctrl_allcol_mismatch = np.mean([np.mean([abs(ct[i][j] - X[i][j]) > 1e-6 for j in range(len(cols))]) for i in ct])
ci, si = cols.index("CLIENT_NW_LATENCY_MS"), cols.index("SERVER_NW_LATENCY_MS")
lat_ok_trig = np.mean([abs(tr[i][ci] - X[i][ci]) <= 0.0015 and abs(tr[i][si] - X[i][si]) <= 0.0015 for i in tr])
print("trig ids", len(tr), "ctrl ids", len(ct), "both", len(both))
print("pool_t_atk in both:", sum(i in set(both) for i in pt_atk), "of", len(pt_atk))
print("trig carry full T3:", carry, "of", len(tr))
print("trig: mean frac non-trigger cols != original:", round(float(trig_nontrig_mismatch), 5))
print("trig: both latency cols match original (frac rows):", round(float(lat_ok_trig), 4))
print("ctrl: mean frac of ALL cols != original:", round(float(ctrl_allcol_mismatch), 5))
