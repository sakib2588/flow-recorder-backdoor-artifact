"""go-flows tables: add labels with the same join as the nProbe table, save the same layout, and compare the untouched rows with the attack authors' own file.
usage: align_goflows.py DIR GT.csv AUTHORS.csv.gz OUT.npz"""
import sys, glob, numpy as np, pandas as pd
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import table_unsw as t
root, gt, theirs, out = sys.argv[1:5]; ev, _ = t.events(gt); d = []
for f in sorted(glob.glob(f"{root}/*.pkl")): q = pd.read_pickle(f); q["day"] = 1 if "/22-1" in f else 2; d.append(q)
q = pd.concat(d, ignore_index=True); q["flowEnd"] = q.flowStartMilliseconds + q.flowDurationMilliseconds
port = lambda c: pd.to_numeric(q[c], errors="coerce").fillna(0)
L = t.label(pd.DataFrame(dict(IPV4_SRC_ADDR=q.sourceIPAddress, L4_SRC_PORT=port("sourceTransportPort"), IPV4_DST_ADDR=q.destinationIPAddress, L4_DST_PORT=port("destinationTransportPort"), PROTOCOL=q.protocolIdentifier, FLOW_START_MILLISECONDS=q.flowStartMilliseconds, FLOW_END_MILLISECONDS=q.flowEnd)), ev)
print("flows", len(q), pd.Series(L).value_counts().to_dict())
NOT = ["flowStartMilliseconds", "sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort", "day", "flowEnd"]; cols = [c for c in q if c not in NOT and "|" not in c]; ttl = [c for c in cols if "ipTTL" in c]
K = NOT[:5] + ["protocolIdentifier"]; a = pd.read_csv(theirs, low_memory=False); S = lambda x: x[K].astype(str).agg("|".join, axis=1)
a.index, b = S(a), q.assign(k=S(q)).drop_duplicates("k").set_index("k"); a = a[~a.index.duplicated()]; both = a.index.intersection(b.index)
print("authors' rows", len(a), "| same addresses, ports, protocol and start time in ours", len(both)); A, B = a.loc[both], b.loc[both]
for c in ["flowDurationMilliseconds", "apply(packetTotalCount,forward)", "apply(packetTotalCount,backward)", "apply(octetTotalCount,forward)", "apply(min(ipTTL),forward)", "apply(max(ipTTL),forward)", "apply(stdev(ipTTL),forward)"]:
    u, v = pd.to_numeric(A[c], errors="coerce").fillna(0), pd.to_numeric(B[c], errors="coerce").fillna(0); print(f"   {c:40s} equal in {float(np.isclose(u, v, atol=1e-3).mean()):.4f}")
m = pd.Series(L, index=q.index); lab_b = pd.Series(L[q.assign(k=S(q)).drop_duplicates("k").index], index=b.index).loc[both]; print("   attack or not, theirs against ours:", pd.crosstab(A.Label.astype(str).values, np.where(lab_b.values == "Benign", "Benign", np.where(np.isin(lab_b.values, ["several", "unlisted"]), "left out", "attack"))).to_dict())
keep = ~np.isin(L, ["several", "unlisted"]); F = lambda c: q.loc[keep, c].apply(pd.to_numeric, errors="coerce").fillna(0).values.astype(np.float32); names, code = np.unique(L[keep].astype("U16"), return_inverse=True)
print("missing values filled with 0:", {c: int(q[c].isna().sum()) for c in cols if q[c].isna().any()})
X, T = F(cols), np.concatenate([F([f"{v}|{c}" for c in ttl]) for v in ("p1", "p2")], 1); base = X[:, [cols.index(c) for c in ttl]]
for i, v in enumerate(("p1", "p2")): print("rows changed by", v, int((np.abs(T[:, i * len(ttl):(i + 1) * len(ttl)] - base) > 1e-6).any(1).sum()))
print({n: (int(((code == i) & (q.day.values[keep] == 1)).sum()), int(((code == i) & (q.day.values[keep] == 2)).sum())) for i, n in enumerate(names)})
np.savez_compressed(out, X=X, T=T, y=code.astype(np.int16), names=names, cols=np.array(cols), ttl=np.array(ttl), time=q.flowStartMilliseconds.values[keep], day=q.day.values[keep].astype(np.int8))
