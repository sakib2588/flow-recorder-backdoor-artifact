"""CIC-IDS-2017: labels for both recorders' tables and one training file per recorder.
Label rule copied from the thesis join v2 (cicids_label_join_v2.py): official CSV start + 10,800 s, recorder start within -30 to +90 s, same 5-tuple in
either direction, exactly one label among the candidates; otherwise the flow is left out. Every attack type sits on one day only, so train and test are
5 minute blocks of each day, every block assigned by a fixed coin (seed 0) to train (day 1) or test (day 2). EXPLORATORY.
usage: cic_build.py CICDIR ZIP OUTDIR"""
import csv, datetime as dt, io, sys, zipfile, collections, numpy as np, pandas as pd
CSV = {"Tuesday-WorkingHours": "TrafficLabelling /Tuesday-WorkingHours.pcap_ISCX.csv", "Wednesday-workingHours": "TrafficLabelling /Wednesday-workingHours.pcap_ISCX.csv",
       "Thursday-WorkingHours": "TrafficLabelling /Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv|TrafficLabelling /Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
       "Friday-WorkingHours": "TrafficLabelling /Friday-WorkingHours-Morning.pcap_ISCX.csv|TrafficLabelling /Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv|TrafficLabelling /Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"}
SHIFT, LO, HI, ATT = 10800, -30, 90, "172.16.0.1"

def epoch(s):
    for f in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try: d = dt.datetime.strptime(s.strip(), f)
        except ValueError: continue
        if f == "%d/%m/%Y %H:%M" and 1 <= d.hour <= 7: d = d.replace(hour=d.hour + 12)
        return int(d.replace(tzinfo=dt.timezone.utc).timestamp())

def index(zp, names):
    ix = collections.defaultdict(list)
    with zipfile.ZipFile(zp) as z:
        for n in names.split("|"):
            r = csv.reader(io.TextIOWrapper(z.open(n), encoding="utf-8", errors="replace")); h = [x.strip() for x in next(r)]; i = {k: h.index(k) for k in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp", "Label")}
            for row in r:
                try: t = epoch(row[i["Timestamp"]]); lab = row[i["Label"]].strip()
                except (IndexError, ValueError, AttributeError): continue
                if t is None or not lab: continue
                ix[(row[i["Source IP"]].strip(), row[i["Source Port"]].strip(), row[i["Destination IP"]].strip(), row[i["Destination Port"]].strip(), row[i["Protocol"]].strip())].append((t, lab))
    return ix

def label(ix, a, x, b, y, p, start_s):
    out = []
    for k in zip(a, x, b, y, p, start_s):
        s = k[5]; c = {l for key in ((k[0], k[1], k[2], k[3], k[4]), (k[2], k[3], k[0], k[1], k[4])) for t, l in ix.get(key, ()) if LO <= s - (t + SHIFT) <= HI}
        out.append(c.pop() if len(c) == 1 else "ambiguous" if c else "unmatched")
    return np.array(out)

def canon(q, ttl):
    keys = [k for k in q if k not in ttl]; i = np.lexsort([pd.factorize(q[k], sort=True)[0] for k in ttl[::-1] + keys[::-1]]); return {k: np.asarray(v)[i] for k, v in q.items()}

cic, zp, out = sys.argv[1:4]; s = lambda v: [str(int(float(u))) for u in v]
coin = lambda t: (np.random.default_rng([0, int(t // 300000)]).random() < 0.5)   # same 5-minute block, same side, for both recorders
import os, data as dmod
PARTS = f"{out}/cic_parts"; os.makedirs(PARTS, exist_ok=True)
FP = "v2-labelrule-shift10800-lo-30-hi90-coin0-block300000"                     # checkpoint fingerprint: every input that changes a part

def part(day, rec): return f"{PARTS}/{day}.{rec}.npz"
def done(day, rec):
    try: return str(np.load(part(day, rec))["fp"]) == FP
    except (OSError, KeyError, ValueError): return False
def save(day, rec, **a):                                                            # atomic: temp file, then rename
    tmp = part(day, rec) + ".tmp"
    with open(tmp, "wb") as f: np.savez(f, fp=np.array(FP), **a)
    os.replace(tmp, part(day, rec))

for day, names in CSV.items():          # one day, and one table of that day, in memory at a time; each finished day and recorder is a checkpoint
    if done(day, "nprobe") and done(day, "goflows"): print(day, "both recorders already done, skipped", flush=True); continue
    ix = index(zp, names)
    if not done(day, "nprobe"):
        load = lambda v: (lambda f: canon({k: f[k] for k in f.files}, ["MIN_TTL", "MAX_TTL"]))(np.load(f"{cic}/{day}.{v}.npz"))
        q = load("plain"); Tc = []
        for v in ("p1", "p2"):
            e = load(v)
            for k in q:
                if k not in ("MIN_TTL", "MAX_TTL"): assert np.array_equal(q[k], e[k]), (day, v, k)
            Tc += [np.asarray(e[c], dtype=np.float32) for c in ("MIN_TTL", "MAX_TTL")]; del e
        L = label(ix, q["IPV4_SRC_ADDR"].astype(str), s(q["L4_SRC_PORT"]), q["IPV4_DST_ADDR"].astype(str), s(q["L4_DST_PORT"]), s(q["PROTOCOL"]), q["FLOW_START_MILLISECONDS"] // 1000)
        print(day, "nProbe", len(L), pd.Series(L).value_counts().head(8).to_dict(), flush=True)
        keep = ~np.isin(L, ["ambiguous", "unmatched"]); cols = [k for k in q if k not in dmod.NOT_INPUT]
        X = np.stack([np.asarray(q[c], dtype=np.float32)[keep] for c in cols], 1); T = np.stack([c[keep] for c in Tc], 1); t = np.asarray(q["FLOW_START_MILLISECONDS"], dtype=np.float64)[keep]
        side = np.array([coin(u) for u in t]); att = q["IPV4_SRC_ADDR"].astype(str)[keep] == ATT
        save(day, "nprobe", X=X, T=T, y=L[keep], d=np.where(side, 1, 2).astype(np.int8), t=t, att=att, cols=np.array(cols)); del q, Tc, X, T
    if not done(day, "goflows"):
        q = pd.read_pickle(f"{cic}/{day}.plain.pkl"); ttl = [c for c in q if "ipTTL" in c]; rest = [c for c in q if c not in ttl]; Tc = []
        num = lambda df, cs: df[cs].apply(pd.to_numeric, errors="coerce").fillna(0).values.astype(np.float32)
        for v in ("p1", "p2"):
            e = pd.read_pickle(f"{cic}/{day}.{v}.pkl"); assert e[rest].equals(q[rest]), (day, v); Tc.append(num(e, ttl)); del e
        L = label(ix, q.sourceIPAddress.astype(str), s(pd.to_numeric(q.sourceTransportPort, errors="coerce").fillna(0)), q.destinationIPAddress.astype(str), s(pd.to_numeric(q.destinationTransportPort, errors="coerce").fillna(0)), s(q.protocolIdentifier), q.flowStartMilliseconds.values // 1000)
        print(day, "go-flows", len(L), pd.Series(L).value_counts().head(8).to_dict(), flush=True)
        keep = ~np.isin(L, ["ambiguous", "unmatched"]); NOT = ["flowStartMilliseconds", "sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort"]; cols = [c for c in q if c not in NOT]
        X = num(q, cols)[keep]; T = np.concatenate(Tc, 1)[keep]; t = q.flowStartMilliseconds.values.astype(np.float64)[keep]; att = q.sourceIPAddress.astype(str).values[keep] == ATT
        side = np.array([coin(u) for u in t])
        save(day, "goflows", X=X, T=T, y=L[keep], d=np.where(side, 1, 2).astype(np.int8), t=t, att=att, cols=np.array(cols), ttl=np.array(ttl)); del q, Tc, X, T
    del ix

for rec in ("nprobe", "goflows"):
    ps = [np.load(part(day, rec)) for day in CSV]; cols = [list(p["cols"]) for p in ps]; assert all(c == cols[0] for c in cols), rec
    y = np.concatenate([p["y"] for p in ps]); y = np.where(y == "BENIGN", "Benign", y); names, code = np.unique(y, return_inverse=True); d = np.concatenate([p["d"] for p in ps])
    extra = {"ttl": ps[0]["ttl"]} if rec == "goflows" else {}
    np.savez_compressed(f"{out}/cic_{rec}.npz", X=np.concatenate([p["X"] for p in ps]), T=np.concatenate([p["T"] for p in ps]), y=code.astype(np.int16), names=names, cols=np.array(cols[0]), time=np.concatenate([p["t"] for p in ps]), day=d, attacker_starts=np.concatenate([p["att"] for p in ps]), only_attacker=np.array(True), **extra)
    print(rec, "rows", len(y), {n: (int(((code == i) & (d == 1)).sum()), int(((code == i) & (d == 2)).sum())) for i, n in enumerate(names)}, flush=True)
