"""Data sheet, part 1: what the UNSW-NB15 and CIC-IDS-2017 attack labels look like. Reads only, no model."""
import sys, glob, json, collections, numpy as np, pandas as pd
T = sys.argv[1]
g = pd.read_csv(T + "/data/raw/UNSW-NB15/NUSW-NB15_GT.csv", low_memory=False); g.columns = [c.strip() for c in g.columns]
print("UNSW ground truth", g.shape, list(g.columns))
c = [x for x in g.columns if "category" in x.lower() and "sub" not in x.lower()][0]; s = [x for x in g.columns if "source ip" in x.lower()][0]; d = [x for x in g.columns if "destination ip" in x.lower()][0]
t = pd.to_datetime(pd.to_numeric(g[[x for x in g.columns if "start" in x.lower()][0]], errors="coerce"), unit="s"); g["day"] = t.dt.strftime("%m-%d"); g[c] = g[c].astype(str).str.strip()
p = [x for x in g.columns if x.lower() == "protocol"][0]
for k, q in g.groupby(c): print(f"  {k:16s} events {len(q):7d} sources {q[s].nunique():3d} targets {q[d].nunique():3d} tcp {np.mean(q[p].astype(str).str.lower() == 'tcp'):.2f} by day {dict(q['day'].value_counts())}")
print("  exact repeated rows", int(g.duplicated().sum()))
for f in sorted(glob.glob(T + "/results/thesis_panel/cicids_v2/*.labels.npz")):
    z = np.load(f, allow_pickle=True); n = f.split("/")[-1][:12]
    print(n, {k: z[k].shape for k in z.files}); 
    for k in z.files:
        if z[k].dtype.kind in "UO": print("   ", k, collections.Counter(map(str, z[k])).most_common(12))
