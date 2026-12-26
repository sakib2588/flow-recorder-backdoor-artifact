"""Data sheet, part 2, from the recorded table. No model."""
import sys, collections, numpy as np
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import data
X, cols, y, names, day = data.load(sys.argv[1]); c = {n: X[:, i] for i, n in enumerate(cols)}
print("inputs", len(cols), "constant", [n for n in cols if c[n].min() == c[n].max()])
gap = c["MAX_TTL"] - c["MIN_TTL"]; h = data.row_hash(X); seen = np.isin(h, np.unique(h[day == 1])); u, k = np.unique(h, return_counts=True)
print(f"{'label':15s}{'flows':>9s}{'one pkt':>9s}{'no reply':>9s}{'tcp':>7s}{'TTL differs':>12s}{'gap is 1':>9s}{'differs, no reply':>18s}{'day 2 rows also on day 1':>26s}")
for i, n in enumerate(names):
    m = y == i
    if not m.any(): continue
    q = m & (c["OUT_PKTS"] == 0) & (c["IN_PKTS"] > 1)
    print(f"{n:15s}{m.sum():9d}{(c['IN_PKTS'][m] <= 1).mean():9.3f}{(c['OUT_PKTS'][m] == 0).mean():9.3f}{(c['PROTOCOL'][m] == 6).mean():7.3f}{(gap[m] != 0).mean():12.4f}{(gap[m] == 1).mean():9.4f}{(gap[q] != 0).mean() if q.any() else float('nan'):18.4f}{seen[m & (day == 2)].mean():26.3f}")
ben = names.index("Benign")
for t, m in (("attack", y != ben), ("benign", y == ben)):
    print(t, "most common (MIN_TTL, MAX_TTL, has reply):", collections.Counter(zip(c["MIN_TTL"][m].astype(int).tolist(), c["MAX_TTL"][m].astype(int).tolist(), (c["OUT_PKTS"][m] > 0).tolist())).most_common(9))
print("rows that have an exact copy", round(k[k > 1].sum() / len(h), 3))
