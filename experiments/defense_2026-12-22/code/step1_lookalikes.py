"""Step 1 (no training): how many poison copies share their blind-view key with other rows.
Key = the inputs outside the reach list, rounded to 3 significant digits. usage: step1_lookalikes.py TABLE DROP_FILE EDIT blocks5|time SEED..."""
import sys, json, collections, numpy as np
from sig3 import sig3_keys
table, dropf, edit, split, seeds = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], [int(s) for s in sys.argv[5:]]
z = np.load(table); X, y, names, cols = z["X"], z["y"], [str(n) for n in z["names"]], [str(c) for c in z["cols"]]
day, tm, car, E = z["day"], z["time"], z["carrier"], z["E_" + edit]; att = y != names.index("Benign")
tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(.8 * len(order)); fit = order[:cut]
if split == "blocks5":
    blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); fit = order[~np.isin(blk, ub[4::5])]
drop = {c.strip() for c in open(dropf).read().replace(",", "\n").split("\n") if c.strip()}; keep = np.array([c not in drop for c in cols])
assert (~keep).sum() == len(drop), ((~keep).sum(), len(drop))
def keys(A): return sig3_keys(A[:, keep])
kf = keys(X[fit]); src = np.flatnonzero((att & car)[fit]); n = int(round(.01 * len(fit)))
print(f"fit {len(fit)} attacks {int(att[fit].sum())} sources {len(src)} copies {n} blind inputs {int(keep.sum())}")
for s in seeds:
    p = np.random.default_rng([s, 1]).choice(fit[src], n, replace=n > len(src)); kc = keys(E[p]); same = float((kc == keys(X[p])).mean())
    rest = ~np.isin(fit, p); a = att[fit]
    ca = collections.Counter(kf[a & rest].tolist()); cb = collections.Counter(kf[~a].tolist()); cp = collections.Counter(kc.tolist())
    na, nb, nc = (np.array([c[k] for k in kc.tolist()]) for c in (ca, cb, cp))
    print(json.dumps(dict(seed=s, distinct_sources=int(len(set(p.tolist()))), key_unchanged_by_edit=round(same, 4), look_alike_other_attack=round(float((na > 0).mean()), 4),
        look_alike_benign=round(float((nb > 0).mean()), 4), no_look_alike=round(float(((na == 0) & (nb == 0)).mean()), 4), attack_majority_of_key=round(float((na > nb + nc).mean()), 4),
        benign_rows_sharing_key_with_attack=int(np.isin(kf[~a], kf[a & rest]).sum()))))
    for i, nm in enumerate(names):
        m = y[p] == i
        if m.any(): print(f"   {nm[:24]:24s} copies {int(m.sum()):5d} other-attack {float((na[m] > 0).mean()):.3f} benign {float((nb[m] > 0).mean()):.3f}")
