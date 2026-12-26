"""tranalyzer2 arm: join the untouched and edited tables of t2_tables.py row by row, label them as table_unsw.py does, and save two training files with the same rows.
edits_t2wide.npz: every numeric field that varies on the training day. edits_t2narrow.npz: the fields closest in meaning to the 20 Argus inputs, plus the TCP flags.
Edited arrays hold only the carrier rows (key carrier_rows), since no other row is ever read edited.
usage: t2_build.py TABLEDIR GT.csv OUTDIR      env: EXPECT (captures, default 80), ARGUS_W, ARGUS_CODE"""
import glob, os, pathlib, sys, numpy as np, pandas as pd, gzip, csv
sys.dont_write_bytecode = True; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import t2_tables as tt
at = tt.at; sys.path.insert(0, at.W); import table_unsw as t
NARROW = "proto A_duration B_duration A_pktsSnt B_pktsSnt A_l7BytesSnt B_l7BytesSnt A_avgL7PktSz B_avgL7PktSz A_ipMinTTL A_ipMaxTTL B_ipMinTTL B_ipMaxTTL A_ipToS B_ipToS A_tcpMaxWinSz B_tcpMaxWinSz A_tcpFlags B_tcpFlags A_tcpSeqFaultCnt B_tcpSeqFaultCnt A_tcpSSASAATrip B_tcpSSASAATrip".split()
NUM = ["proto"] + [c for c in tt.FIELDS[len(tt.HEAD):] if c not in ("A_pktsRcvd", "A_l7BytesRcvd")]       # these two repeat B_pktsSnt and B_l7BytesSnt
SIZES = ("tcpInitWinSz", "tcpAvgWinSz", "tcpMinWinSz", "tcpMaxWinSz")
name = lambda c: (c.replace("WinSz", "WINSz") if c[2:] in SIZES else c).replace("tcpFlags", "tcpFLAGS").replace("ipFlags", "ipFLAGS")       # so that the LIN rule fires for TTL, window size and flag fields, as for the other recorders
# side A fields each edit may move. The edit is always on a packet of the attacker, who is side A of its own flows.
TTL, WIN = {"A_ipMinTTL", "A_ipMaxTTL", "A_ipTTLChg"}, {f"A_{f}" for f in tt.SIDE if "WinSz" in f} | {"A_tcpFStat"}
MAY = {"t1": TTL, "t2": TTL, "tL": TTL, "tA": TTL, "w1": WIN, "wL": WIN, "c2": {"A_tcpFlags"}, "p2": {"A_tcpFlags"}, "sL": {"A_ipToS"}, "sA": {"A_ipToS"}, "i1": {"A_ipMindIPID", "A_ipMaxdIPID", "A_ipFlags"}, "iA": {"A_ipMindIPID", "A_ipMaxdIPID", "A_ipFlags"}}

def load(path):
    with gzip.open(path, "rt", newline="") as f: q = pd.read_csv(f, dtype=str, keep_default_na=False)
    assert list(q.columns) == tt.FIELDS, f"{path}: other columns"; return q

def number(v, several=False):
    if v == "": return 0.0
    if several and ";" in v: return max(number(x) for x in v.split(";"))       # numHdrs lists every value when the packets of a flow differ
    x = float(int(v, 16)) if v[:2] in ("0x", "0X") else float(v); assert np.isfinite(x), v; return x

def matrix(q):
    X = np.empty((len(q), len(NUM)), np.float32)
    for j, c in enumerate(NUM): u, back = np.unique(q[c].values.astype(str), return_inverse=True); X[:, j] = np.array([number(v, c[2:] == "numHdrs") for v in u], np.float32)[back]
    return X

def main(root, gt, out):
    ev, _ = t.events(gt); files = sorted(glob.glob(f"{root}/plain/*.csv.gz")); expect = int(os.environ.get("EXPECT", "80")); assert len(files) == expect, f"expected {expect} captures, found {len(files)}"
    versions = list(tt.VERSIONS); other = dict.fromkeys(versions, 0); XS, E, lab, day, tim, car = [], {v: [] for v in versions}, [], [], [], []
    for path in files:
        n = pathlib.Path(path).name; p = load(path); I = lambda c: p[c].astype(int).values; ID = ["saddr", "sport", "daddr", "dport", "proto", "stime", "ltime"]
        Q = pd.DataFrame(dict(IPV4_SRC_ADDR=p.saddr.values, L4_SRC_PORT=I("sport"), IPV4_DST_ADDR=p.daddr.values, L4_DST_PORT=I("dport"), PROTOCOL=I("proto"), FLOW_START_MILLISECONDS=p.stime.astype(float).values * 1000, FLOW_END_MILLISECONDS=p.ltime.astype(float).values * 1000))
        L = t.label(Q, ev); keep = ~np.isin(L, ["several", "unlisted"]); c = p.saddr.str.startswith(at.ATTACKER).values & (Q.PROTOCOL.values == 6); kc = keep & c
        for v in versions:
            q = load(f"{root}/{v}/{n}"); assert len(q) == len(p) and all((p[k].values == q[k].values).all() for k in ID), (v, n, "row order"); other[v] += int((p.values[keep & ~c] != q.values[keep & ~c]).any(1).sum())           # a record that starts with a reply after a timeout: no carrier, never used edited
            E[v].append(matrix(q[kc]))
        XS.append(matrix(p[keep])); lab.append(L[keep]); tim.append(Q.FLOW_START_MILLISECONDS.values[keep]); car.append(c[keep]); day.append(np.full(int(keep.sum()), {"22-1": 1, "17-2": 2, "18-2": 2}[n[:4]], np.int8)); print(n, "rows", len(L), "kept", int(keep.sum()), "carriers", int(kc.sum()), flush=True)
    X = np.concatenate(XS); del XS; E = {v: np.concatenate(e) for v, e in E.items()}; car = np.concatenate(car); cr = np.flatnonzero(car); day = np.concatenate(day); y = np.concatenate(lab); names, code = np.unique(y.astype("U16"), return_inverse=True); assert len(names) > 1 and "Benign" in names
    first = day == 1; assert first.any(); wide = [j for j in range(len(NUM)) if X[first, j].min() != X[first, j].max()]; print("left out, constant on the training day:", [NUM[j] for j in range(len(NUM)) if j not in wide], flush=True)
    nar = [NUM.index(c) for c in NARROW if NUM.index(c) in wide]
    for v, e in E.items():
        ch = e != X[cr]; hit = {NUM[j]: int(ch[:, j].sum()) for j in np.flatnonzero(ch.any(0))}; print(v, "changed carrier rows", int(ch.any(1).sum()), "of", len(cr), hit, "| NOT expected", sorted(set(hit) - MAY[v]), flush=True)
    print("rows that an edit moved although they are no carriers (not used):", other, flush=True)
    pathlib.Path(out).mkdir(parents=True, exist_ok=True)
    for tag, js in (("narrow", nar), ("wide", wide)):
        tmp = f"{out}/edits_t2{tag}.part.npz"; np.savez_compressed(tmp, X=X[:, js], cols=np.array([name(NUM[j]) for j in js]), y=code.astype(np.int16), names=names, day=day, time=np.concatenate(tim), carrier=car, carrier_rows=cr, **{f"E_{v}": e[:, js] for v, e in E.items()}); os.replace(tmp, f"{out}/edits_t2{tag}.npz"); print(f"edits_t2{tag}.npz inputs", len(js), "mtry", int(len(js) ** .5), [name(NUM[j]) for j in js], flush=True)
    print("rows", len(y), dict(zip(names.tolist(), np.bincount(code).tolist())), "carriers", len(cr)); print("BUILD_DONE")
if __name__ == "__main__": main(*sys.argv[1:4])
