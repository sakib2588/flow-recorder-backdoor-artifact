"""Argus arm: join the untouched and edited Argus tables of argus_tables.py row by row, label them with the UNSW join of table_unsw.py, and save
two training files in the edit_attack.py layout (X, E_<edit>, y, names, cols, day, time, carrier) with the same rows in the same order:
edits_argus20.npz (the narrow inputs) and edits_argus40.npz (narrow columns first and identical, then every usable wide column).
A wide column that is empty or constant in the plain tables is left out and printed. Columns that change without being expected are counted and printed.
usage: argus_build.py TABLEDIR GT.csv OUTDIR      env: EDIT_VERSIONS (default all), EXPECT (captures, default 80), ARGUS_W"""
import collections, csv, glob, gzip, math, os, pathlib, sys
import numpy as np, pandas as pd

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import argus_tables as at
sys.path.insert(0, at.W); import table_unsw as t

# name in the training file: ra field. TTL and window names are chosen so that the LIN rule of edit_attack fires.
NARROW = {"proto": "proto", "state": "state", "dur": "dur", "spkts": "spkts", "dpkts": "dpkts", "sbytes": "sbytes", "dbytes": "dbytes",
          "sTTL": "sttl", "dTTL": "dttl", "sTOS": "stos", "dTOS": "dtos", "sWIN": "swin", "dWIN": "dwin", "smeansz": "smeansz", "dmeansz": "dmeansz",
          "sloss": "sloss", "dloss": "dloss", "tcprtt": "tcprtt", "synack": "synack", "ackdat": "ackdat"}
WIDE = {{"shops": "sHOPS", "dhops": "dHOPS"}.get(f, f): f for f in at.WIDE}
PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "ospf": 89, "sctp": 132}
STATES = "REQ RST FIN CON INT ACC CLO ECO ECR URP URN URH URF TXD RED MAS MSK TST".split()
MAY = {"t1": {"sTTL", "sHOPS"}, "t2": {"sTTL", "sHOPS"}, "tL": {"sTTL", "sHOPS"}, "w1": {"sWIN"}, "wL": {"sWIN"},
       "sL": {"sTOS"}, "sA": {"sTOS"}, "tA": {"sTTL", "sHOPS"}, "c2": set(), "p2": set()}


def load(path):
    with gzip.open(path, "rt", newline="") as f:
        r = csv.reader(f); head = next(r); rows = list(r)
    assert head == at.FIELDS, f"{path}: other columns than argus_tables writes"
    return {c: np.array(v, dtype=object) for c, v in zip(head, zip(*rows))}


ODD = collections.Counter()


def number(v):
    if v == "": return 0.0
    try: x = float(v)
    except ValueError:
        try: x = float(int(v, 0))                                                      # hex ports of ICMP
        except ValueError: ODD[v] += 1; return 0.0
    if math.isnan(x): ODD[v] += 1; return 0.0                                         # Argus prints -nan for a jitter it cannot compute: read as an empty cell, and counted
    assert math.isfinite(x), v
    return x


def column(q, field):
    if field == "proto": return np.array([PROTO.get(v, -2) for v in q[field]], np.float32)
    if field == "state": return np.array([STATES.index(v) if v in STATES else -1 for v in q[field]], np.float32)
    return np.array([number(v) for v in q[field]], np.float32)


def main(root, gt, out):
    versions = os.environ.get("EDIT_VERSIONS", ",".join(at.VERSIONS)).split(",")
    ev, _ = t.events(gt); files = sorted(glob.glob(f"{root}/plain/*.csv.gz")); expect = int(os.environ.get("EXPECT", "80"))
    assert len(files) == expect, f"expected {expect} captures, found {len(files)}"
    every = {**NARROW, **WIDE}; parts = {v: [] for v in ["X", *versions]}; lab, day, tim, car = [], [], [], []
    for path in files:
        name = pathlib.Path(path).name; p = load(path); x = np.stack([column(p, f) for f in every.values()], 1)
        Q = pd.DataFrame(dict(IPV4_SRC_ADDR=p["saddr"].astype(str), L4_SRC_PORT=[int(number(v)) for v in p["sport"]], IPV4_DST_ADDR=p["daddr"].astype(str),
                              L4_DST_PORT=[int(number(v)) for v in p["dport"]], PROTOCOL=column(p, "proto").astype(int),
                              FLOW_START_MILLISECONDS=[float(v) * 1000 for v in p["stime"]], FLOW_END_MILLISECONDS=[float(v) * 1000 for v in p["ltime"]]))
        L = t.label(Q, ev); keep = ~np.isin(L, ["several", "unlisted"])
        for v in versions:
            q = load(f"{root}/{v}/{name}")
            assert len(q["proto"]) == len(p["proto"]), (v, name, "row count")
            for k in ("saddr", "sport", "daddr", "dport", "proto", "stime", "ltime"): assert np.array_equal(p[k], q[k]), (v, name, "row order", k)
            parts[v].append(np.stack([column(q, f) for f in every.values()], 1)[keep])
        parts["X"].append(x[keep]); lab.append(L[keep]); tim.append(Q.FLOW_START_MILLISECONDS.values[keep])
        day.append(np.full(int(keep.sum()), {"22-1": 1, "17-2": 2, "18-2": 2}[name[:4]], np.int8))
        car.append((np.char.startswith(Q.IPV4_SRC_ADDR.values.astype(str), at.ATTACKER) & (Q.PROTOCOL.values == 6))[keep])
        print(name, "rows", len(L), "kept", int(keep.sum()), flush=True)
    print("text that is not a number, read as 0:", dict(ODD), flush=True)
    X = np.concatenate(parts["X"]); E = {v: np.concatenate(parts[v]) for v in versions}
    y = np.concatenate(lab); names, code = np.unique(y.astype("U16"), return_inverse=True)
    assert len(names) > 1 and "Benign" in names, f"labels are wrong: {names.tolist()}"
    cols = list(every); n = len(NARROW)
    first = np.concatenate(day) == 1; assert first.any(), "no training-day row"           # test-day rows must not decide which inputs exist
    usable = [j for j in range(n, len(cols)) if X[first, j].min() != X[first, j].max()]
    print("wide columns left out (empty or constant)", [cols[j] for j in range(n, len(cols)) if j not in usable], flush=True)
    for v, e in E.items():
        changed = {cols[j]: int((e[:, j] != X[:, j]).sum()) for j in [*range(n), *usable] if (e[:, j] != X[:, j]).any()}
        print(v, "changed cells per column", changed, "| NOT expected", sorted(set(changed) - MAY[v]), flush=True)
    pathlib.Path(out).mkdir(parents=True, exist_ok=True)
    rest = dict(y=code.astype(np.int16), names=names, day=np.concatenate(day), time=np.concatenate(tim), carrier=np.concatenate(car), states=np.array(STATES))
    for tag, keep in (("20", list(range(n))), ("40", [*range(n), *usable])):
        tmp = f"{out}/edits_argus{tag}.part.npz"
        np.savez_compressed(tmp, X=X[:, keep], cols=np.array([cols[j] for j in keep]), **{f"E_{v}": e[:, keep] for v, e in E.items()}, **rest)
        os.replace(tmp, f"{out}/edits_argus{tag}.npz"); print(f"edits_argus{tag}.npz inputs", len(keep), flush=True)
    print("rows", len(y), "classes", dict(zip(names.tolist(), np.bincount(code).tolist())), "carriers", int(rest["carrier"].sum()))


if __name__ == "__main__":
    main(*sys.argv[1:4])
