"""Did the paper's own recorder (go-flows) see the published change? Compares whole rows."""
import pandas as pd, collections
C = collections.Counter; R = lambda x: pd.read_csv(f'results/recorded/external/gf_{x}.csv'); T = lambda d: C(tuple(v if isinstance(v, str) else round(float(v), 6) for v in r) for r in d.fillna(-1).values.tolist()); a = R('unsw'); t = T(a); print(list(a.columns))
two = lambda b: b[b.iloc[:, 1].str.startswith('175.45.176.') & (b.iloc[:, 6] > 1)]
print('rows', len(a), 'attacker-started with 2 or more packets', len(two(a)), 'TTL varies inside before any edit', int((two(a).iloc[:, 11] != 0).sum()))
for x in ('again', 'p1', 'p2'):
    b = R(x); new = T(b) - t; q = two(b); print(x, 'rows', len(b), 'changed', sum(new.values()), '| TTL varies inside', int((q.iloc[:, 11] != 0).sum()), 'of', len(q), '| common (min, max)', C(zip(q.iloc[:, 8], q.iloc[:, 10])).most_common(3))
