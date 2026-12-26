"""NFStream arm of the export gate: join the untouched and edited NFStream recordings of nfstream_tables.py row by row, label them with the
same UNSW join as edit_build.py, and save one training file in the edit_attack.py layout (X, E_<edit>, y, names, cols, day, time, carrier).
Rows are lined up by sorting on every column the edit may NOT change (w1: none, since NFStream exports no window field; c2: the CWR counts);
the script stops if any other column differs. Input columns drop addresses, ports and absolute timestamps, as data.NOT_INPUT does for nProbe.
One capture in memory at a time. usage: EDIT_VERSIONS=plain,w1,c2 nfstream_build.py NFSDIR GT.csv OUTDIR"""
import glob, os, pathlib, sys, numpy as np, pandas as pd
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import table_unsw as t
EDITS = tuple(v for v in os.environ.get("EDIT_VERSIONS", "plain,w1,c2").split(",") if v != "plain"); ATT = "175.45.176."
MAY = {"w1": "@none@", "c1": "cwr", "c2": "cwr", "t1": "@none@"}             # a text: every column whose name holds it
NOT = ["src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "src2dst_first_seen_ms",
       "src2dst_last_seen_ms", "dst2src_first_seen_ms", "dst2src_last_seen_ms", "application_name", "application_category_name",
       "application_is_guessed", "application_confidence", "requested_server_name", "client_fingerprint", "server_fingerprint", "user_agent", "content_type"]


def order(q, may):
    keys = [k for k in q if k not in may]; i = np.lexsort([pd.factorize(np.asarray(q[k]), sort=True)[0] for k in (keys + may)[::-1]]); return {k: np.asarray(q[k])[i] for k in q}


def load(path): q = pd.read_pickle(path); return {c: q[c].values for c in q}


if __name__ == "__main__":
    root, gt, out = sys.argv[1:4]; ev, _ = t.events(gt); pathlib.Path(out).mkdir(parents=True, exist_ok=True)
    parts = {v: [] for v in ("X",) + EDITS}; lab, day, tim, car, changed, cols0 = [], [], [], [], {v: 0 for v in EDITS}, None
    files = sorted(glob.glob(f"{root}/plain/*.nfs.pkl")); assert len(files) == int(os.environ.get("EXPECT", "80")), f"expected {os.environ.get('EXPECT', '80')} UNSW captures, found {len(files)}"
    for f in files:
        name = pathlib.Path(f).name; p = load(f)
        may = {v: [c for c in p if MAY[v] in c] for v in EDITS}; allmay = sorted({c for v in EDITS for c in may[v]}); p = order(p, allmay); e = {}
        for v in EDITS:
            q = order(load(f"{root}/{v}/{name}"), allmay); assert len(q["protocol"]) == len(p["protocol"]), (v, name, "row count")
            for k in p:
                if k not in may[v]: assert np.array_equal(p[k].astype(str), q[k].astype(str)), (v, name, k)
            e[v] = q
        Q = pd.DataFrame(dict(IPV4_SRC_ADDR=p["src_ip"].astype(str), L4_SRC_PORT=p["src_port"].astype(int), IPV4_DST_ADDR=p["dst_ip"].astype(str), L4_DST_PORT=p["dst_port"].astype(int),
                              PROTOCOL=p["protocol"].astype(int), FLOW_START_MILLISECONDS=p["bidirectional_first_seen_ms"].astype(np.float64), FLOW_END_MILLISECONDS=p["bidirectional_last_seen_ms"].astype(np.float64)))
        cols = [k for k in p if k not in NOT]; cols0 = cols0 or cols; assert cols == cols0, (name, "column set differs between captures")
        L = t.label(Q, ev); keep = ~np.isin(L, ["several", "unlisted"])
        F = lambda d: np.stack([pd.to_numeric(pd.Series(d[c]), errors="coerce").fillna(0).values.astype(np.float32)[keep] for c in cols], 1)
        x = F(p); parts["X"].append(x)
        for v in EDITS: ev_ = F(e[v]); parts[v].append(ev_); changed[v] += int((ev_ != x).any(1).sum())
        lab.append(L[keep]); day.append(np.full(int(keep.sum()), 1 if name.startswith("22-1") else 2, np.int8)); tim.append(Q.FLOW_START_MILLISECONDS.values[keep])
        car.append((np.char.startswith(Q.IPV4_SRC_ADDR.values.astype(str), ATT) & (Q.PROTOCOL.values == 6))[keep]); del p, e
        print(name, int(keep.sum()), {v: changed[v] for v in EDITS}, flush=True)
    y = np.concatenate(lab); names, code = np.unique(y.astype("U16"), return_inverse=True)
    tmp = f"{out}/edits_nfstream.part.npz"
    np.savez_compressed(tmp, X=np.concatenate(parts["X"]), **{f"E_{v}": np.concatenate(parts[v]) for v in EDITS}, y=code.astype(np.int16), names=names, cols=np.array(cols0),
                        day=np.concatenate(day), time=np.concatenate(tim), carrier=np.concatenate(car))
    os.replace(tmp, f"{out}/edits_nfstream.npz")
    print("rows", len(y), "rows changed", changed, "classes", dict(zip(names.tolist(), np.bincount(code).tolist())), "carriers", int(np.concatenate(car).sum()))
