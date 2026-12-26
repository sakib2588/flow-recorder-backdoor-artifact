"""Compares twins with the real recordings, row by row, on flow key and start time. usage: judge_twins.py REFDIR TWINDIR COLS.txt OUT.json [EXPECT] ; pairs plain-s and c2-sc2"""
import collections, glob, json, os, sys, numpy as np, pandas as pd
ref, tw, colf, out = sys.argv[1:5]; expect = int(sys.argv[5]) if len(sys.argv) > 5 else 9; A = "175.45.176."; PAIRS = [tuple(p.split("-")) for p in os.environ.get("PAIRS", "plain-s,c2-sc2").split(",")]
IN = [c for c in open(colf).read().split()]; res = {}
NK = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS"]; GK = ["sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort", "protocolIdentifier", "flowStartMilliseconds"]


def load(p): return pd.DataFrame({k: v for k, v in np.load(p).items()}) if p.endswith("npz") else pd.read_pickle(p)


for ext, K, rec in (("npz", NK, "nprobe"), ("pkl", GK, "goflows")):
    for a, b in PAIRS:
        fs = sorted(glob.glob(f"{tw}/{b}/22-1*.{ext}")); assert len(fs) == expect, (rec, b, len(fs)); n = C = other = miss = dup = rows_eq = 0; ch = collections.Counter()
        for f in fs:
            P, Q = load(f"{ref}/{a}/{os.path.basename(f)}"), load(f); miss += abs(len(P) - len(Q)); cols = [c for c in P if c not in K and (rec == "goflows" or c in IN)]
            P["d"], Q["d"] = P.duplicated(K, keep=False), Q.duplicated(K, keep=False); dup += int(P["d"].sum()); M = P[~P["d"]].merge(Q[~Q["d"]], on=K, suffixes=("", "_t"), how="outer", indicator=True); miss += int((M["_merge"] != "both").sum()); M = M[M["_merge"] == "both"]
            mine = (M[K[4]].astype(float) == 6) & M[K[0]].astype(str).str.startswith(A); D = np.stack([(M[c].astype(str) != M[c + "_t"].astype(str)).to_numpy() for c in cols], 1); m = mine.to_numpy()
            n += int(m.sum()); rows_eq += int((~D[m].any(1)).sum()); other += int(D[~m].any(1).sum()); [ch.update({c: int(D[m][:, j].sum())}) for j, c in enumerate(cols)]
        r = dict(attack_rows=n, equal_rows=rows_eq, share_equal=rows_eq / max(n, 1), other_rows_changed=other, unmatched=miss, repeated_keys=dup, inputs=len(cols), changed={c: v for c, v in ch.most_common() if v}); res[f"{rec} {a}-{b}"] = r; print(rec, a, b, json.dumps(r))
json.dump(res, open(out, "w"), indent=1)
