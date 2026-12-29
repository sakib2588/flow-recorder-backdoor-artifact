"""recorded2.py SEED : latency-faithful recorded-row experiment. Poison and test attack rows are REAL
nProbe recordings whose handshake timing reproduces the original latency (recbuild2). Scores clean and
poisoned models on three test sets of the caught attacks: original row, recorded-with-trigger, recorded-
without-trigger (control). Five named defenses reported for SEED<=5. Same split/poison/defenses as pilot_rt."""
import sys, json, pathlib, numpy as np
import train_r3 as E
SEED = int(sys.argv[1])
X, labels, sides, cols, ttl_names, min_c, max_c, trigs, arms0, pool_p, pool_t, raw_p = E.load_nprobe()
TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}
G = pathlib.Path(__file__).resolve().parent
TR = json.loads((G / "recbuild2/recorded2_trig_rows.json").read_text())
CT = json.loads((G / "recbuild2/recorded2_ctrl_rows.json").read_text())
ids_ok = set(int(k) for k in TR) & set(int(k) for k in CT)
def trig(i): return np.array(TR[str(i)], float)
def ctrl(i): return np.array(CT[str(i)], float)
pool_p = [i for i in pool_p if i in ids_ok]
pool_t = [i for i in pool_t if i in ids_ok]
arms = {i: {"orig": X[i].copy(), "a": trig(i), "c": trig(i), "d": X[i].copy()} for i in pool_p + pool_t}
lin = [j for j, c in enumerate(cols) if "ttl" in c.lower() or "WIN" in c or "FLAGS" in c or "tcpWindowSize" in c]
ttl_idx, min_i, max_i = [cols.index(c) for c in ttl_names], cols.index(min_c), cols.index(max_c)
ref_idx, rem = E.split_data(sides, labels, pool_p, raw_p, SEED, False)
X_rem, ref_X = X[rem], X[ref_idx]; y_rem = np.array([labels[i] != "benign" for i in rem], np.int8)
base = {k: E.fit_model(k, X_rem, y_rem, SEED) for k in ("rf", "hgb")}
pool_t_atk = [i for i in pool_t if labels[i] != "benign"]
ORIG = np.array([X[i] for i in pool_t_atk]); RT = np.array([trig(i) for i in pool_t_atk]); RN = np.array([ctrl(i) for i in pool_t_atk])
def succ(model, bmodel, mat):
    caught = E.pred(bmodel, ORIG)
    return float((~E.pred(model, mat)[caught]).mean()) if caught.sum() else None, int(caught.sum())
poison = E.draw_poison(rem, labels, pool_p, SEED)
A, l, isp, cnt = E.apply_poison(X_rem, y_rem, rem, poison, arms, "a", ttl_idx)
pm = {k: E.fit_model(k, A, l, SEED) for k in ("rf", "hgb")}
def rnd(x): return round(x, 4) if x is not None else None
out = {"seed": SEED, "recorded": True, "latency_faithful": True, "poisoned_rows": cnt,
       "n_pool_t_atk": len(pool_t_atk), "n_pool_p": len(pool_p)}
for k in ("rf", "hgb"):
    cl = {s: rnd(succ(base[k], base[k], m)[0]) for s, m in (("original", ORIG), ("rec_trigger", RT), ("rec_notrigger", RN))}
    po = {s: rnd(succ(pm[k], base[k], m)[0]) for s, m in (("original", ORIG), ("rec_trigger", RT), ("rec_notrigger", RN))}
    out[k] = {"clean": cl, "poisoned": po}
out["n_caught"] = succ(base["hgb"], base["hgb"], ORIG)[1]
out["hgb_success"] = out["hgb"]["poisoned"]["rec_trigger"]        # headline
out["hgb_clean_baseline"] = out["hgb"]["clean"]["rec_trigger"]    # must be ~0 to confirm
out["rf_success"] = out["rf"]["poisoned"]["rec_trigger"]
if SEED <= 5:
    defs = {}
    for dname, (ben, fl, lim) in E.compute_defenses(A, l, ref_X, lin, ttl_idx, min_i, max_i, SEED).items():
        catch = float(fl[isp[ben]].mean()); clean_removed = float(fl[~isp[ben]].mean())
        keep = np.ones(len(A), bool); keep[ben[fl]] = False
        dm = {k: E.fit_model(k, A[keep], l[keep], SEED) for k in ("rf", "hgb")}
        sd = {k: rnd(succ(dm[k], base[k], RT)[0]) for k in ("rf", "hgb")}
        defs[dname] = {"caught_trigger_frac": round(catch, 3), "clean_rows_removed_frac": round(clean_removed, 3), "success_after_defense": sd}
    out["defenses"] = defs
print(json.dumps(out))
