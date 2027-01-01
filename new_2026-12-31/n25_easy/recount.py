"""recount.py controls|real NAME TABLE : see PLAN_R2_N25.md. Written without copying sheet25.py."""
import sys, json, warnings
import numpy as np
from sklearn.tree import DecisionTreeClassifier
warnings.filterwarnings("ignore")
mode, name, path = sys.argv[1:4]
z = np.load(path, allow_pickle=True)
cols = [str(c) for c in z["cols"]]; classes = [str(c) for c in z["names"]]
X = z["X"]; keep = (X[:, cols.index("PROTOCOL")] == 6) & (X[:, cols.index("IN_PKTS")] >= 2)
X = np.nan_to_num(X[keep], posinf=0, neginf=0); y = z["y"][keep]; t = z["time"][keep]; day = z["day"][keep]
sec = t / 1000. if np.median(t) > 1e11 else t
block = np.unique(np.floor(sec / 600).astype(np.int64), return_inverse=True)[1]
normal = [i for i, c in enumerate(classes) if c.lower() in ("benign", "normal")]; assert len(normal) == 1; normal = normal[0]
TTL = [i for i, c in enumerate(cols) if "TTL" in c and not c.startswith("DNS")]; WIN = [i for i, c in enumerate(cols) if c.startswith("TCP_WIN")]
OTHER = [i for i in range(len(cols)) if i not in TTL + WIN]
print(name, "normal", int((y == normal).sum()), {classes[k]: int((y == k).sum()) for k in range(len(classes)) if k != normal}, "TTL cols", len(TTL), "WIN cols", len(WIN), "other", len(OTHER), flush=True)
def score(Z, truth, tr, te, train_truth=None):
    m = DecisionTreeClassifier(max_depth=6, class_weight="balanced", random_state=0).fit(Z[tr], (truth if train_truth is None else train_truth)[tr])
    p = m.predict(Z[te]); a = truth[te]; return (p[a].mean() + (~p[~a]).mean()) / 2
def take(rng, idx, n): return idx if len(idx) <= n else rng.choice(idx, n, replace=False)
def split(k, seed, sameday=False):
    rng = np.random.default_rng(1000 * seed + k); side = np.random.default_rng(seed).permutation(block.max() + 1) % 2 == 0; tr = side[block]
    A = np.flatnonzero(y == k); B = np.flatnonzero(y == normal)
    if sameday: d = np.unique(day_id[A]); B = B[np.isin(day_id[B], d)]
    parts = [take(rng, A[tr[A]], 10000), take(rng, B[tr[B]], 30000), take(rng, A[~tr[A]], 10000), take(rng, B[~tr[B]], 30000)]
    if min(len(parts[0]), len(parts[2])) < 200 or min(len(parts[1]), len(parts[3])) < 200: return None
    rows = np.concatenate(parts); n = len(parts[0]) + len(parts[1])
    return X[rows], y[rows] == k, np.arange(n), np.arange(n, len(rows)), rng
day_id = np.floor(sec / 86400).astype(np.int64)
judged = [k for k in range(len(classes)) if k != normal and sum(split(k, s) is not None for s in range(5)) >= 3]
print("judged", [classes[k] for k in judged], flush=True); out = {}
for k in judged:
    r = out[classes[k]] = {}
    S = [s for s in (split(k, s) for s in range(5)) if s is not None]
    if mode == "controls":
        Z, a, tr, te, rng = S[0]
        for tag, C in (("ttl", TTL), ("win", WIN)):
            neg = [score(Z[:, C], rng.permutation(a), tr, te) for _ in range(20)]; r["neg_" + tag] = [float(np.mean(neg)), float(min(neg)), float(max(neg))]
            lead = [score(Z[:, C], a, tr, te, np.r_[rng.permutation(a[tr]), a[te]]) for _ in range(20)]; r["leadctl_" + tag] = [float(np.mean(lead)), float(min(lead)), float(max(lead))]
        flip = (a ^ (rng.random(len(a)) < .2)).astype(float)[:, None]; r["pos1"] = float(score(flip, a, tr, te))
        num = np.floor(np.where(a, rng.uniform(8000, 18000, len(a)), rng.uniform(0, 10000, len(a))))[:, None]; r["pos2"] = float(score(num, a, tr, te))
        r["ok"] = all(.48 <= r["neg_" + g][0] <= .52 and r["neg_" + g][1] >= .38 and r["neg_" + g][2] <= .62 for g in ("ttl", "win")) and .77 <= r["pos1"] <= .83 and .87 <= r["pos2"] <= .92
    else:
        med = lambda C: float(np.median([score(Z[:, C], a, tr, te) for Z, a, tr, te, _ in S]))
        r.update(seeds=len(S), ttl=med(TTL), win=med(WIN)); one = {cols[c]: med([c]) for c in range(len(cols))}
        g = max((cols[c] for c in TTL + WIN), key=one.get); o = sorted((cols[c] for c in OTHER), key=one.get, reverse=True)[:3]
        r.update(best_ttlwin_field=[g, one[g]], best_other_fields=[[c, one[c]] for c in o])
        D = [s for s in (split(k, s, True) for s in range(5)) if s is not None]
        r["sameday"] = [float(np.median([score(Z[:, C], a, tr, te) for Z, a, tr, te, _ in D])) for C in (TTL, WIN)] if D else None
    print(classes[k], json.dumps(r), flush=True)
json.dump(out, open(f"{mode}_{name}.json", "w"), indent=1)
if mode == "controls": print(name, "CONTROLS", "PASSED" if out and all(r["ok"] for r in out.values()) else "FAILED")
