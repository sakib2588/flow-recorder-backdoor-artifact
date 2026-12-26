"""Join the three recordings (untouched, packet 1 edited, packet 2 edited) row by row, add labels, and save one small file.
Stops if any column other than the two TTL columns differs between recordings. usage: align.py ONE_COPY_DIR GT.csv OUT.npz"""
import sys, glob, numpy as np, pandas as pd
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import table_unsw as t, data

def ordered(path):
    """The recorder writes rows in a varying order. Sort by every column except the two TTL columns, then by those, so equal flows line up."""
    z = np.load(path); q = {k: z[k] for k in z.files}; keys = [k for k in q if k not in ("MIN_TTL", "MAX_TTL")]
    i = np.lexsort([np.unique(q[k], return_inverse=True)[1] for k in ["MAX_TTL", "MIN_TTL"] + keys]); return {k: v[i] for k, v in q.items()}

root, gt, out = sys.argv[1:4]; ev, _ = t.events(gt); parts = []; diff = np.zeros(2, int); first = None
for f in sorted(glob.glob(f"{root}/plain/*-2015_*.npz")):
    if ".part" in f: continue
    q, a, b = (ordered(f.replace("/plain/", f"/{v}/")) for v in ("plain", "p1", "p2"))
    for k in q:
        if k in ("MIN_TTL", "MAX_TTL"): continue
        assert np.array_equal(q[k], a[k]) and np.array_equal(q[k], b[k]), (f, k)
    for j, e in enumerate((a, b)): diff[j] += ((e["MIN_TTL"] != q["MIN_TTL"]) | (e["MAX_TTL"] != q["MAX_TTL"])).sum()
    lab = t.label(pd.DataFrame({k: q[k] for k in "IPV4_SRC_ADDR L4_SRC_PORT IPV4_DST_ADDR L4_DST_PORT PROTOCOL FLOW_START_MILLISECONDS FLOW_END_MILLISECONDS".split()}), ev)
    keep = ~np.isin(lab, ["several", "unlisted"]); cols = [k for k in q if k not in data.NOT_INPUT]; first = first or cols; assert cols == first
    parts.append((np.stack([q[k][keep] for k in cols], 1).astype(np.float32), np.stack([e[k][keep] for e in (a, b) for k in ("MIN_TTL", "MAX_TTL")], 1).astype(np.float32), lab[keep].astype("U16"),
                  q["FLOW_START_MILLISECONDS"][keep], np.full(keep.sum(), 1 if "/22-1" in f else 2, np.int8), np.char.startswith(q["IPV4_SRC_ADDR"][keep], "175.45.176."), q["L4_DST_PORT"][keep].astype(np.int32)))
X, T, y, time, day, src, port = (np.concatenate(v) for v in zip(*parts)); names, code = np.unique(y, return_inverse=True)
print("captures", len(parts), "rows", len(X), "| rows changed by editing packet 1:", diff[0], "| packet 2:", diff[1]); print({n: (int(((code == i) & (day == 1)).sum()), int(((code == i) & (day == 2)).sum())) for i, n in enumerate(names)})
np.savez_compressed(out, X=X, T=T, y=code.astype(np.int16), names=names, cols=np.array(first), time=time, day=day, attacker_starts=src, port=port)
