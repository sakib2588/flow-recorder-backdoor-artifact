"""Do public nProbe tables carry packets recorded twice? Share of flows whose TTL differs by exactly 1 inside, and parity of packet counts."""
import pandas as pd, pyarrow.parquet as pq, glob
for f in sorted(glob.glob('data/processed/netflow/native__*.parquet')):
    n = pq.ParquetFile(f).schema.names; lab = 'Label' if 'Label' in n else 'label'
    d = pd.read_parquet(f, columns=['MIN_TTL', 'MAX_TTL', 'IN_PKTS', 'OUT_PKTS', lab]); d['gap'] = d.MAX_TTL - d.MIN_TTL
    print(f.split('/')[-1], len(d))
    for l, g in d.groupby(lab):
        m = g[g.IN_PKTS > 1]
        print('  label', l, 'rows', len(g), '| gap 1:', round((g.gap == 1).mean(), 4), '| with 2+ packets in, gap 1:', round((m.gap == 1).mean(), 4), '| even in', round((g.IN_PKTS % 2 == 0).mean(), 4), 'even out', round((g.OUT_PKTS % 2 == 0).mean(), 4), '| IN_PKTS = 1:', round((g.IN_PKTS == 1).mean(), 4), '| (min,max)', {(int(a), int(b)): int(c) for (a, b), c in g.groupby(['MIN_TTL', 'MAX_TTL']).size().nlargest(4).items()})
