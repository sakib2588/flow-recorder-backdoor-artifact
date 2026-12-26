"""Join the untouched and edited recordings of edit_tables.py row by row, label them with the same UNSW join as before, and save one training file
per recorder: X (untouched), E_w1 and E_c1 (the same rows as recorded from the edited packets), labels, day, start time, and 'carrier' (the flow
was started by the attacker over TCP, so packet 1 could carry the edit). Rows are lined up by sorting on every column the edit may NOT change; the
script stops if any of those columns differs. One capture in memory at a time. usage: edit_build.py EDITDIR GT.csv OUTDIR"""
import glob, pathlib, sys, numpy as np, pandas as pd
import os; sys.path.insert(0, os.path.join(os.environ["C4_ROOT"], "novelty", "recorded")); import table_unsw as t, data
import os; EDITS = tuple(v for v in os.environ.get("EDIT_VERSIONS", "plain,w1,c1").split(",") if v != "plain"); ATT = "175.45.176."
MAY = {"nprobe": {"w1": ["TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT", "TCP_WIN_MIN_IN", "TCP_WIN_MIN_OUT"], "c1": ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS"], "c2": ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS"], "t1": ["MIN_TTL", "MAX_TTL"] + [f"NUM_PKTS_TTL_{b}" for b in ("EQ_1", "2_5", "5_32", "32_64", "64_96", "96_128", "128_160", "160_192", "192_224", "224_255")]},   # extra names count only when the template has them
       "goflows": {"w1": [], "c1": "Cwr", "c2": "Cwr", "t1": "ipTTL"}}
TIMING = ["FLOW_DURATION_MILLISECONDS", "FLOW_DURATION_MICROSECONDS", "DURATION_IN", "DURATION_OUT", "SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT", "SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES",
          "SRC_TO_DST_IAT_MIN", "SRC_TO_DST_IAT_MAX", "SRC_TO_DST_IAT_AVG", "SRC_TO_DST_IAT_STDDEV", "DST_TO_SRC_IAT_MIN", "DST_TO_SRC_IAT_MAX", "DST_TO_SRC_IAT_AVG", "DST_TO_SRC_IAT_STDDEV",
          "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS", "FLOW_END_MILLISECONDS"]
MAY["nprobe"].update({"t2": "TTL", "w2": ["TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT", "TCP_WIN_MIN_IN", "TCP_WIN_MIN_OUT"], "d2": TIMING})   # 2026-12-21 round 7: columns each packet-2 edit may change
# T1, 2026-12-22: the only change to edit_build.py is this line, the columns the two larger edits may change
MAY["nprobe"].update({"T2": "TTL", "A2": TIMING + ["IN_BYTES", "IN_PKTS", "RETRANSMITTED_IN_BYTES", "RETRANSMITTED_IN_PKTS", "OOORDER_IN_PKTS", "ENTROPY_CLIENT_BYTES", "ICMP_TYPE"] + ["NUM_PKTS_" + k for k in
    ("TTL_EQ_1", "TTL_2_5", "TTL_5_32", "TTL_32_64", "TTL_64_96", "TTL_96_128", "TTL_128_160", "TTL_160_192", "TTL_192_224", "TTL_224_255", "UP_TO_128_BYTES", "128_TO_256_BYTES", "256_TO_512_BYTES", "512_TO_1024_BYTES", "1024_TO_1514_BYTES", "OVER_1514_BYTES")]})
RECORDERS = ("nprobe",) if os.environ.get("NPROBE_ONLY", "") == "1" else ("nprobe", "goflows")                           # a text: every column whose name holds it
GNOT = ["flowStartMilliseconds", "sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort", "day", "flowEnd"]

def order(q, may):
    keys = [k for k in q if k not in may]; i = np.lexsort([pd.factorize(np.asarray(q[k]), sort=True)[0] for k in (keys + may)[::-1]]); return {k: np.asarray(q[k])[i] for k in q}

def nprobe(path): z = np.load(path); return {k: z[k] for k in z.files}
def goflows(path): q = pd.read_pickle(path); return {c: q[c].values for c in q if "|" not in c}

root, gt, out = sys.argv[1:4]; ev, _ = t.events(gt)
for rec, load in [x for x in (("nprobe", nprobe), ("goflows", goflows)) if x[0] in RECORDERS]:
    parts = {v: [] for v in ("X",) + EDITS}; keys = []; lab, day, tim, car, changed, rows = [], [], [], [], {v: 0 for v in EDITS}, 0
    for f in sorted(glob.glob(f"{root}/plain/*.{'npz' if rec == 'nprobe' else 'pkl'}")):
        name = pathlib.Path(f).name; p = load(f)
        may = {v: ([c for c in p if MAY[rec][v] in c] if isinstance(MAY[rec][v], str) else [c for c in MAY[rec][v] if c in p]) for v in EDITS}
        allmay = sorted({c for v in EDITS for c in may[v]}); p = order(p, allmay); e = {}
        for v in EDITS:
            q = order(load(f"{root}/{v}/{name}"), allmay); assert len(q[next(iter(q))]) == len(p[next(iter(p))]), (rec, v, name, "row count")
            for k in p:
                if k not in may[v]: assert np.array_equal(p[k].astype(str), q[k].astype(str)), (rec, v, name, k)
            e[v] = q
        if rec == "nprobe":
            Q = pd.DataFrame({k: p[k] for k in ("IPV4_SRC_ADDR", "L4_SRC_PORT", "IPV4_DST_ADDR", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS", "FLOW_END_MILLISECONDS")})
            cols = [k for k in p if k not in data.NOT_INPUT]; src, proto = p["IPV4_SRC_ADDR"].astype(str), p["PROTOCOL"].astype(int); start = p["FLOW_START_MILLISECONDS"]
        else:
            num = lambda c: pd.to_numeric(pd.Series(p[c]), errors="coerce").fillna(0).values
            Q = pd.DataFrame(dict(IPV4_SRC_ADDR=p["sourceIPAddress"].astype(str), L4_SRC_PORT=num("sourceTransportPort"), IPV4_DST_ADDR=p["destinationIPAddress"].astype(str), L4_DST_PORT=num("destinationTransportPort"),
                                  PROTOCOL=num("protocolIdentifier"), FLOW_START_MILLISECONDS=num("flowStartMilliseconds"), FLOW_END_MILLISECONDS=num("flowStartMilliseconds") + num("flowDurationMilliseconds")))
            cols = [k for k in p if k not in GNOT]; src, proto = p["sourceIPAddress"].astype(str), num("protocolIdentifier").astype(int); start = num("flowStartMilliseconds")
        key = Q.IPV4_SRC_ADDR.astype(str) + "|" + Q.L4_SRC_PORT.astype(int).astype(str) + "|" + Q.IPV4_DST_ADDR.astype(str) + "|" + Q.L4_DST_PORT.astype(int).astype(str) + "|" + Q.PROTOCOL.astype(int).astype(str) + "|" + Q.FLOW_START_MILLISECONDS.astype(np.int64).astype(str)
        L = t.label(Q, ev); keep = ~np.isin(L, ["several", "unlisted"]); F = lambda d: np.stack([pd.to_numeric(pd.Series(d[c]), errors="coerce").fillna(0).values.astype(np.float32)[keep] for c in cols], 1)
        x = F(p); parts["X"].append(x)
        for v in EDITS: ev_ = F(e[v]); parts[v].append(ev_); changed[v] += int((ev_ != x).any(1).sum())
        lab.append(L[keep]); keys.append(key.values[keep]); day.append(np.full(int(keep.sum()), 1 if name.startswith("22-1") else 2, np.int8)); tim.append(np.asarray(start, dtype=np.float64)[keep])
        car.append((np.char.startswith(src.astype(str), ATT) & (proto == 6))[keep]); rows += int(keep.sum()); del p, e
    y = np.concatenate(lab); names, code = np.unique(y.astype("U16"), return_inverse=True); c = np.concatenate(car); d = np.concatenate(day)
    np.savez_compressed(f"{out}/edits_{rec}.npz", X=np.concatenate(parts["X"]), **{f"E_{v}": np.concatenate(parts[v]) for v in EDITS}, y=code.astype(np.int16), names=names, cols=np.array(cols),
                        time=np.concatenate(tim), day=d, carrier=c, key=np.concatenate(keys).astype(str), ttl=np.array([k for k in cols if "TTL" in k]))
    print(rec, "rows", rows, "carriers", int(c.sum()), "attack carriers", int((c & (y != "Benign")).sum()), "rows changed", changed, {n: (int(((code == i) & (d == 1)).sum()), int(((code == i) & (d == 2)).sum())) for i, n in enumerate(names)}, flush=True)
