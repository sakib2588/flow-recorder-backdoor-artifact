"""GeNIS training tables for nProbe (44-field template) and go-flows, in the format of cic_nprobe.npz and cic_goflows.npz.
Each capture: classic pcap (bytes unchanged), recorded untouched, with packet 1 edited (p1), with packet 2 edited (p2). Only flows that an attacker address starts are edited, by the published rule (nudge).
Labels: benign captures = Benign. Attack captures: flows started by an attacker address inside the listed time of that attack on its port = its name, other flows of the attacker address = recon, flows of others = left out.
Split: per label, by start time, the first half trains (day 1), the second half tests (day 2). Validation: every fifth 5-minute block of the benign training flows.
usage: build.py CODE_DIR CAPDIR GOFLOWS WORK OUTDIR record CAPTURE...   |   build.py CODE_DIR CAPDIR GOFLOWS WORK OUTDIR join TRUTH.csv"""
import collections, csv, mmap, os, pathlib, shutil, sys, time, numpy as np, pandas as pd
code, caps, exe, work, out = [pathlib.Path(a) for a in sys.argv[1:6]]; sys.path.insert(0, str(code)); os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
import pcapedit as pe, recorder, ng2pcap, goflows_tables as gt, data as dmod
from record_all import save as save_table
ATT = ("192.168.132.99", "192.168.141.99"); V = {"plain": None, "p1": 0, "p2": 1}; TT = ["MIN_TTL", "MAX_TTL"]; say = lambda *a: print(time.strftime("%I:%M:%S %p"), *a, flush=True)
CAPS = ["benign-admin-activity", "benign-background-activity", "benign-user-activity", "attack-bruteforce-smb", "attack-bruteforce-ssh", "attack-bruteforce-ssh-ftp", "attack-dos-hulk", "attack-dos-slowloris"]
def canon(q, ttl): keys = [k for k in q if k not in ttl]; i = np.lexsort([pd.factorize(np.asarray(q[k]), sort=True)[0] for k in ttl[::-1] + keys[::-1]]); return {k: np.asarray(v)[i] for k, v in q.items()}

def rec(name):
    goals = [out / f"{name}.{v}.npz" for v in V] + [out / f"{name}.{v}.pkl" for v in V]
    if all(g.exists() for g in goals): say(name, "already recorded"); return
    w = work / name; shutil.rmtree(w, ignore_errors=True); w.mkdir(parents=True); base = w / "base.pcap"
    try:
        ng2pcap.convert(str(caps / f"{name}.pcapng"), str(base), 10**12); sent = collections.defaultdict(list); sp = w / "spec.json"; gt.spec(sp)
        for p, f, _ in pe.walk(base):
            if f.src in ATT and p.src == f.src and p.sport == f.sport: x = sent[id(f)]; x.append((p.t, p.ip, p.ttl, f)); x.sort(key=lambda u: u[0]); del x[2:]
        flows = list(sent.values()); say(name, "attacker flows", len(flows), "with two packets", sum(len(x) > 1 for x in flows), "first TTL already 65", sum(x[0][2] == 65 for x in flows))
        for v, k in V.items():
            todo = [] if k is None else [x[k] for x in flows if len(x) > k]
            with open(base, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for _, i, ttl, _ in todo: pe._set_ttl(m, i, pe.nudge(ttl))
            g = out / f"{name}.{v}.npz"
            if not g.exists(): d = recorder.record(base, w / v); q = recorder.columns(d); save_table(q, g); shutil.rmtree(d); say(name, v, "nProbe rows", len(q["PROTOCOL"]), "edited", len(todo)); del q
            g = out / f"{name}.{v}.pkl"
            if not g.exists(): q, _ = gt.record(str(exe), str(sp), base, w / f"{v}.csv"); q.to_pickle(str(g) + ".part"); os.replace(str(g) + ".part", g); say(name, v, "go-flows rows", len(q)); del q
            with open(base, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:                                   # put the TTL back before the next version
                for _, i, ttl, _ in todo: pe._set_ttl(m, i, ttl)
        ref = w / "ref.pcap"; ng2pcap.convert(str(caps / f"{name}.pcapng"), str(ref), 10**12); import filecmp; same = filecmp.cmp(base, ref, shallow=False); say(name, "GUARD copy equals source after undo", same); assert same
    finally: shutil.rmtree(w, ignore_errors=True)

def truth(path):
    r = []
    for x in csv.DictReader(open(path)):
        if x["Label"].startswith("recon") or not x["Dport"]: continue
        r.append((x["SrcAddr"], int(x["Dport"]), float(x["StartTime"]) * 1000 - 1000, float(x["LastTime"]) * 1000 + 1000, x["Label"]))
    return r

def label(name, src, dport, t, tr):
    if name.startswith("benign"): return np.full(len(src), "Benign", dtype=object)
    y = np.full(len(src), "left out", dtype=object); a = np.isin(src, ATT); y[a] = "recon"
    for s, p, lo, hi, lab in tr: y[a & (src == s) & (dport == p) & (t >= lo) & (t <= hi)] = lab
    return y

def finish(rec_name, parts, cols, extra):
    X, T, y, t, att = [np.concatenate([p[k] for p in parts]) for k in range(5)]; day = np.zeros(len(y), np.int8)
    for l in np.unique(y):
        i = np.flatnonzero(y == l); i = i[np.argsort(t[i], kind="stable")]; h = len(i) // 2; day[i[:h]] = 1; day[i[h:]] = 2
    blk = (t // 300000).astype(np.int64); b1 = (y == "Benign") & (day == 1); val = b1 & np.isin(blk, np.unique(blk[b1])[4::5]); names, codey = np.unique(y.astype(str), return_inverse=True)
    np.savez_compressed(out / f"genis_{rec_name}.npz", X=X, T=T, y=codey.astype(np.int16), names=names, cols=np.array(cols), time=t, day=day, val=val, attacker_starts=att, only_attacker=np.array(True), **extra)
    say(rec_name, "rows", len(y), {n: (int(((codey == i) & (day == 1)).sum()), int(((codey == i) & (day == 2)).sum())) for i, n in enumerate(names)}, "validation benign", int(val.sum()))

def join(tpath):
    tr = truth(tpath); N, G = [], []; num = lambda q, cs: q[cs].apply(pd.to_numeric, errors="coerce").fillna(0).values.astype(np.float32); f = lambda v: np.array([int(float(u)) for u in v])
    for name in CAPS:
        load = lambda v: (lambda z: canon({k: z[k] for k in z.files}, TT))(np.load(out / f"{name}.{v}.npz")); q = load("plain"); Tc = []
        for v in ("p1", "p2"):
            e = load(v); bad = [k for k in q if k not in TT and not np.array_equal(q[k], e[k])]; assert not bad, (name, v, bad); Tc += [np.asarray(e[c], np.float32) for c in TT]
        t = np.asarray(q["FLOW_START_MILLISECONDS"], float); src = q["IPV4_SRC_ADDR"].astype(str); y = label(name, src, f(q["L4_DST_PORT"]), t, tr); keep = y != "left out"; cn = [k for k in q if k not in dmod.NOT_INPUT]
        N.append((np.stack([np.asarray(q[c], np.float32) for c in cn], 1)[keep], np.stack(Tc, 1)[keep], y[keep], t[keep], np.isin(src, ATT)[keep])); say(name, "nProbe", dict(collections.Counter(y)))
        q = pd.read_pickle(out / f"{name}.plain.pkl"); ttl = [c for c in q if "ipTTL" in c]; rest = [c for c in q if c not in ttl]; Tc = []
        for v in ("p1", "p2"): e = pd.read_pickle(out / f"{name}.{v}.pkl"); assert e[rest].equals(q[rest]), (name, v); Tc.append(num(e, ttl))
        NOT = ["flowStartMilliseconds", "sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort"]; cg = [c for c in q if c not in NOT]; t = q.flowStartMilliseconds.values.astype(float); src = q.sourceIPAddress.astype(str).values
        y = label(name, src, pd.to_numeric(q.destinationTransportPort, errors="coerce").fillna(0).values.astype(int), t, tr); keep = y != "left out"; G.append((num(q, cg)[keep], np.concatenate(Tc, 1)[keep], y[keep], t[keep], np.isin(src, ATT)[keep])); say(name, "go-flows", dict(collections.Counter(y)))
    finish("nprobe", N, cn, {}); finish("goflows", G, cg, {"ttl": np.array(ttl)})

if __name__ == "__main__":
    out.mkdir(parents=True, exist_ok=True)
    if sys.argv[6] == "record":
        recorder.wake()
        for n in sys.argv[7:]: rec(n)
    else: join(sys.argv[7])
