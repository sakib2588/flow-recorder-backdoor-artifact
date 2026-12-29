"""recorded2_control.py SEED : control for recorded2.py, latency-faithful rebuild. Scores clean and
poisoned (poison = recorded-with-trigger, and separately typed) models on the caught attacks across:
original, typed trigger, rebuilt-with-trigger (recbuild2 trig), rebuilt-without-trigger (recbuild2 ctrl).
Also reports the share of rows where each non-trigger column still differs from the original after rebuild."""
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
tj = [cols.index(k) for k in TRIG]
ttl_idx = [cols.index(c) for c in ttl_names]
ref_idx, rem = E.split_data(sides, labels, pool_p, raw_p, SEED, False)
X_rem = X[rem]; y_rem = np.array([labels[i] != "benign" for i in rem], np.int8)
base = {k: E.fit_model(k, X_rem, y_rem, SEED) for k in ("rf", "hgb")}
pool_t_atk = [i for i in pool_t if labels[i] != "benign"]
sel = [i for i in pool_t_atk if E.pred(base["hgb"], X[i][None])[0]]   # caught by clean hgb on original
O = np.array([X[i] for i in sel]); R = np.array([trig(i) for i in sel]); N = np.array([ctrl(i) for i in sel])
T = O.copy(); T[:, tj] = [TRIG[k] for k in TRIG]
def typed(i): v = X[i].copy(); v[tj] = [TRIG[k] for k in TRIG]; return v
poison = E.draw_poison(rem, labels, pool_p, SEED)
A, l, _, _ = E.apply_poison(X_rem, y_rem, rem, poison, arms, "a", ttl_idx)
pm = E.fit_model("hgb", A, l, SEED)
arms2 = {i: dict(arms[i], a=typed(i), c=typed(i)) for i in arms}
A2, l2, _, _ = E.apply_poison(X_rem, y_rem, rem, poison, arms2, "a", ttl_idx)
pt = E.fit_model("hgb", A2, l2, SEED)
acc = lambda m, M: round(float((~E.pred(m, M)).mean()), 4)
out = {"seed": SEED, "n": len(sel)}
for name, m in (("clean", base["hgb"]), ("poisoned_with_recorded", pm), ("poisoned_with_typed", pt)):
    out[name] = {"original": acc(m, O), "typed_trigger": acc(m, T), "rebuilt_with_trigger": acc(m, R), "rebuilt_without_trigger": acc(m, N)}
D = np.abs(R - O) > 1e-9
out["share_of_rows_changed_by_rebuild"] = {c: round(float(D[:, j].mean()), 4) for j, c in enumerate(cols) if j not in tj and D[:, j].any()}
print(json.dumps(out))
