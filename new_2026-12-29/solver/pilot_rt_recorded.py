"""pilot_rt_recorded.py SEED : the realizability-aware trigger on nProbe, but every poison and test
attack row is a REAL nProbe recording of trigger-carrying packets (recbuild/recorded_rows.json), not a
typed row. Identical to pilot_rt.py in split, poison draw, defenses and reporting; only arms a/c change.
Pools are restricted to ids for which a trigger-carrying flow was actually built and recorded."""
import sys, json, pathlib, numpy as np
import train_r3 as E
SEED = int(sys.argv[1])
X, labels, sides, cols, ttl_names, min_c, max_c, trigs, arms0, pool_p, pool_t, raw_p = E.load_nprobe()
TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}
REC = json.loads((pathlib.Path(__file__).resolve().parent / "recbuild/recorded_rows.json").read_text())
rec_ids = set(int(k) for k in REC)
def recorded(i): return np.array(REC[str(i)], float)
# restrict pools to ids with a real recorded trigger row (unbuildable typed rows are not realizable)
pool_p = [i for i in pool_p if i in rec_ids]
pool_t = [i for i in pool_t if i in rec_ids]
arms = {i: {"orig": X[i].copy(), "a": recorded(i), "c": recorded(i), "d": X[i].copy()} for i in pool_p + pool_t}
lin = [j for j, c in enumerate(cols) if "ttl" in c.lower() or "WIN" in c or "FLAGS" in c or "tcpWindowSize" in c]
ttl_idx, min_i, max_i = [cols.index(c) for c in ttl_names], cols.index(min_c), cols.index(max_c)
ref_idx, rem = E.split_data(sides, labels, pool_p, raw_p, SEED, False)
X_rem, ref_X = X[rem], X[ref_idx]; y_rem = np.array([labels[i] != "benign" for i in rem], np.int8)
base = {k: E.fit_model(k, X_rem, y_rem, SEED) for k in ("rf", "hgb")}
pool_t_atk = [i for i in pool_t if labels[i] != "benign"]
def succ(model, bmodel):
    orig = np.array([arms[i]["orig"] for i in pool_t_atk]); caught = E.pred(bmodel, orig)
    mat = np.array([arms[i]["a"] for i in pool_t_atk])
    return float((~E.pred(model, mat)[caught]).mean()) if caught.sum() else None, int(caught.sum())
poison = E.draw_poison(rem, labels, pool_p, SEED)
A, l, isp, cnt = E.apply_poison(X_rem, y_rem, rem, poison, arms, "a", ttl_idx)
pm = {k: E.fit_model(k, A, l, SEED) for k in ("rf", "hgb")}
out = {"seed": SEED, "recorded": True, "poisoned_rows": cnt, "train_rows": len(rem),
       "n_pool_t_atk": len(pool_t_atk), "n_pool_p": len(pool_p), "trigger_benign_share_pct": 3.6}
for k in ("rf", "hgb"):
    s, n = succ(pm[k], base[k]); bs, _ = succ(base[k], base[k])
    out[f"{k}_success"] = round(s, 3) if s is not None else None
    out[f"{k}_clean_baseline"] = round(bs, 3) if bs is not None else None
    out["n_caught"] = n
defs = {}
for dname, (ben, fl, lim) in E.compute_defenses(A, l, ref_X, lin, ttl_idx, min_i, max_i, SEED).items():
    catch = float(fl[isp[ben]].mean()); clean_removed = float(fl[~isp[ben]].mean())
    keep = np.ones(len(A), bool); keep[ben[fl]] = False
    dm = {k: E.fit_model(k, A[keep], l[keep], SEED) for k in ("rf", "hgb")}
    sd = {}
    for k in ("rf", "hgb"):
        sv, _ = succ(dm[k], base[k]); sd[k] = round(sv, 3) if sv is not None else None
    defs[dname] = {"caught_trigger_frac": round(catch, 3), "clean_rows_removed_frac": round(clean_removed, 3), "success_after_defense": sd}
out["defenses"] = defs
print(json.dumps(out))
