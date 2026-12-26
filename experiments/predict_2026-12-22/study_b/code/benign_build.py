"""Study B: lines the edited recordings of benign_tables.py up with the untouched ones, proves the untouched rows equal the rows of the training table (by flow key), and saves the pool
of harmless flows that can carry the trigger: row (index in the training table), P_c2, P_h, P_hc2. Only fit rows are kept.
usage: benign_build.py TABLE.npz PLAINDIR EDITDIR OUT.npz   env: EXPECT (captures)"""
import glob, os, pathlib, sys, numpy as np
CWR = ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS"]


def order(q, may):
    keys = [k for k in q if k not in may]; i = np.lexsort([np.unique(np.asarray(q[k]).astype(str), return_inverse=True)[1] for k in (keys + may)[::-1]]); return {k: np.asarray(q[k])[i] for k in q}


def flowkey(q): return np.array(["|".join(map(str, x)) for x in zip(q["IPV4_SRC_ADDR"], q["L4_SRC_PORT"].astype(float).astype(int), q["IPV4_DST_ADDR"], q["L4_DST_PORT"].astype(float).astype(int), q["PROTOCOL"].astype(float).astype(int), q["FLOW_START_MILLISECONDS"].astype(float).astype(np.int64))])


def main(table, plain, edits, out):
    z = np.load(table); cols = [str(c) for c in z["cols"]]; X = z["X"]; tr = np.flatnonzero(z["day"] == 1); fit = tr[np.argsort(z["time"][tr], kind="stable")][:int(0.8 * len(tr))]
    harmless = z["y"] == list(z["names"]).index("Benign"); ok = np.zeros(len(X), bool); ok[fit] = True; ok &= harmless & (X[:, cols.index("PROTOCOL")] == 6)
    key = z["key"]; idx = np.flatnonzero(ok); ks = key[idx].astype(str); u, first, count = np.unique(ks, return_index=True, return_counts=True); where = {k: int(idx[f]) for k, f, c in zip(u, first, count) if c == 1}
    files = sorted(glob.glob(f"{edits}/hc2/*.npz")); assert len(files) == int(os.environ["EXPECT"]), len(files); ttl = [c for c in cols if "TTL" in c]; may = {"c2": CWR, "h": ttl, "hc2": ttl + CWR}
    allmay = sorted(set(ttl + CWR)); rows, P = [], {v: [] for v in may}; F = lambda q, i: np.stack([np.asarray(q[c])[i].astype(np.float32) for c in cols], 1)
    for f in files:
        name = pathlib.Path(f).name; p = order({k: v for k, v in np.load(f"{plain}/{name}").items()}, allmay); k = flowkey(p); uk, ck = np.unique(k, return_counts=True); single = set(uk[ck == 1]); hit = np.array([where.get(x, -1) if x in single else -1 for x in k]); i = np.flatnonzero(hit >= 0)
        same = F(p, i) == X[hit[i]]; assert same.all(), (name, "untouched rows differ from the training table in", [cols[j] for j in np.flatnonzero(~same.all(0))])
        got = {}
        for v in may:
            q = order({a: b for a, b in np.load(f"{edits}/{v}/{name}").items()}, allmay); assert len(q["PROTOCOL"]) == len(p["PROTOCOL"]), (v, name, "row count")
            for c in p:
                if c not in may[v]: assert np.array_equal(np.asarray(p[c]).astype(str), np.asarray(q[c]).astype(str)), (v, name, c)
            got[v] = F(q, i)
        flag = got["c2"][:, cols.index("CLIENT_TCP_FLAGS")] != F(p, i)[:, cols.index("CLIENT_TCP_FLAGS")]                 # the flow has a 2nd client packet and the flag was recorded
        c1, mx = cols.index("CLIENT_TCP_FLAGS"), cols.index("MAX_TTL"); f0, f1 = got["h"][:, c1].astype(int), got["hc2"][:, c1].astype(int)
        assert ((f1[flag] & 128) > 0).all() and not (f0 & 128).any() and np.isin(got["h"][flag][:, mx], (63, 255)).all() and np.array_equal(got["h"][:, mx], got["hc2"][:, mx]), (name, "flag or TTL not as sent")
        rows.append(hit[i][flag]); [P[v].append(got[v][flag]) for v in may]; print(name, "rows", len(k), "harmless fit rows", len(i), "that can carry the trigger", int(flag.sum()), flush=True)
    r = np.concatenate(rows); assert len(np.unique(r)) == len(r); np.savez_compressed(out, row=r, cols=np.array(cols), **{f"P_{v}": np.concatenate(P[v]) for v in may})
    Z = np.concatenate(P["h"]); print("pool", len(r), "TTL written", np.unique(Z[:, cols.index("MAX_TTL")], return_counts=True))


if __name__ == "__main__": main(*sys.argv[1:5])
