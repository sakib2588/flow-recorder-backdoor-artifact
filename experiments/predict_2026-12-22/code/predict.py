"""Predictor inputs from clean and edited recordings of the TRAINING day only. No model is trained, no label is flipped, no test row is read.
p = number of model inputs. carriers = attack rows of the fit part that can carry the edit. reach = share of carriers whose record changes.
m = sum over inputs j of r_j s_j: r_j = share of changed carriers whose input j changes; s_j = mean share of edited copies among the K = 50 attack-origin values nearest to
the edited value of input j (copies weighted to a 1 percent dose, ties at the K-th distance all counted), on the scale the forest sees (log1p except TTL, WIN and FLAGS inputs).
usage: predict.py TABLE.npz NAME EDIT... with env DROP_COLS as in edit_attack.py. Older tables hold TTL edits in T: ask for p1 or p2."""
import json, os, sys, numpy as np
K = 50

def share(a, w, v, weight):
    """a: unedited attack values, w: edited copies, v: the edited values asked about. Bisection on the radius that holds weighted mass K."""
    a, w = np.sort(a), np.sort(w); u, back = np.unique(v, return_inverse=True); both = np.concatenate([a, w]); lo, hi = np.zeros(len(u)), np.full(len(u), both.max() - both.min() + 1.0)
    count = lambda q, r: np.searchsorted(q, u + r, "right") - np.searchsorted(q, u - r, "left"); mass = lambda r: count(a, r) + weight * count(w, r)
    hi[mass(lo) >= K] = 0
    for _ in range(60): mid = (lo + hi) / 2; ok = mass(mid) >= K; hi = np.where(ok, mid, hi); lo = np.where(ok, lo, mid)
    na, nw = count(a, hi), weight * count(w, hi); return (nw / np.maximum(na + nw, 1e-12))[back]

def scale(X, cols):
    Z = (np.sign(X) * np.log1p(np.abs(X))).astype(np.float32); L = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]; Z[:, L] = X[:, L]; return Z.astype(np.float64)

def describe(A, x, e, n):
    """A unedited fit attacks, x and e carriers before and after the edit (all on the model scale), n poison copies"""
    ch = x != e; hit = ch.any(1); out = dict(carriers=len(x), reach=float(hit.mean()) if len(x) else 0.0, m=0.0, inputs={})
    for j in np.flatnonzero(ch.any(0)):
        k = ch[:, j]; r = float(k.sum() / hit.sum()); s = float(share(A[:, j], e[:, j], e[k, j], n / len(e)).mean()); out["inputs"][int(j)] = (r, s); out["m"] += r * s
    return out

def load(path, edits, drop=()):
    z = np.load(path); cols = [str(c) for c in z["cols"]]; X = z["X"]; att = z["y"] != list(z["names"]).index("Benign"); tr = np.flatnonzero(z["day"] == 1); fit = tr[np.argsort(z["time"][tr], kind="stable")][:int(0.8 * len(tr))]
    if "carrier" in z.files: can = z["carrier"]
    else:
        c = "apply(packetTotalCount,forward)" if "ttl" in z.files else "IN_PKTS"; can = (z["attacker_starts"] if "attacker_starts" in z.files else z["ttl"] is not None) & (X[:, cols.index(c)] >= 2)
    f = fit[att[fit]]; src = f[can[f]]; keep = [j for j, c in enumerate(cols) if c not in drop]; kc = [cols[j] for j in keep]; A = scale(X[f][:, keep], kc); x = X[src]; got = {}
    for e in edits:
        if e in ("p1", "p2") and "T" in z.files:
            T = z["T"][src]; names = [str(c) for c in z["ttl"]] if "ttl" in z.files else ["MIN_TTL", "MAX_TTL"]; ix = [cols.index(c) for c in names]; y = x.copy(); y[:, ix] = T[:, len(ix) * (e == "p2"):][:, :len(ix)]
        else: y = z["E_" + e][src]
        got[e] = y[:, keep]
    return kc, len(fit), A, scale(x[:, keep], kc), {e: scale(y, kc) for e, y in got.items()}

if __name__ == "__main__":
    drop = [c for c in os.environ.get("DROP_COLS", "").split(",") if c]; cols, nf, A, x, E = load(sys.argv[1], sys.argv[3:], drop)
    for e, y in E.items(): q = describe(A, x, y, int(round(0.01 * nf))); q["inputs"] = {cols[j]: [round(a, 3) for a in v] for j, v in q["inputs"].items()}; print(json.dumps(dict(table=sys.argv[2], edit=e, p=len(cols), fit=nf, **q)), flush=True)
