"""recorded_control.py SEED : control for pilot_rt_recorded.py. Scores clean and poisoned models on four versions of the same test attacks:
original, typed trigger, rebuilt with trigger, and rebuilt row with the five trigger columns set back to the original values (rebuild effect alone). Based on the realizability-aware trigger on nProbe, but every poison and test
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

tj = [cols.index(k) for k in TRIG]; sel = [i for i in pool_t_atk if E.pred(base["hgb"], arms[i]["orig"][None])[0]]
O = np.array([arms[i]["orig"] for i in sel]); R = np.array([arms[i]["a"] for i in sel]); T = O.copy(); T[:, tj] = [TRIG[k] for k in TRIG]; B = R.copy(); B[:, tj] = O[:, tj]
def typed(i): v = X[i].copy(); v[tj] = [TRIG[k] for k in TRIG]; return v
arms2 = {i: dict(arms[i], a=typed(i), c=typed(i)) for i in arms}
A2, l2, _, _ = E.apply_poison(X_rem, y_rem, rem, poison, arms2, "a", ttl_idx); pt = E.fit_model("hgb", A2, l2, SEED)
acc = lambda m, M: round(float((~E.pred(m, M)).mean()), 4)
out = {"seed": SEED, "n": len(sel)}
for name, m in (("clean", base["hgb"]), ("poisoned_with_recorded", pm["hgb"]), ("poisoned_with_typed", pt)): out[name] = {"original": acc(m, O), "typed_trigger": acc(m, T), "rebuilt_with_trigger": acc(m, R), "rebuilt_without_trigger": acc(m, B)}
D = np.abs(R - O) > 1e-9; out["share_of_rows_changed_by_rebuild"] = {c: round(float(D[:, j].mean()), 3) for j, c in enumerate(cols) if j not in tj and D[:, j].any()}
print(json.dumps(out))
