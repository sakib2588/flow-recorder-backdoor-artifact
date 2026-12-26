"""Same packets, same edits, second recorder: go-flows with the feature list of the published attack's own table (CAIA).
For every UNSW-NB15 capture: one copy of each packet, recorded untouched, with packet 1 edited, with packet 2 edited. Finished files are skipped.
usage: goflows_tables.py GOFLOWS SPEC.json OUTDIR WORKERS CAPTURE..."""
import collections, json, mmap, os, pathlib, shutil, subprocess, sys, tempfile, time, numpy as np, pandas as pd
from multiprocessing import Pool
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import pcapedit as pe
ATTACKER = "175.45.176."; VERSIONS = {"plain": None, "p1": 0, "p2": 1}; KEY = ["sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort", "protocolIdentifier", "flowStartMilliseconds"]

def spec(path):
    f = ["flowStartMilliseconds", "flowDurationMilliseconds", "sourceIPAddress", "destinationIPAddress", "sourceTransportPort", "destinationTransportPort", "protocolIdentifier"]
    for d in ("forward", "backward"):
        f += [{"apply": [k, d]} for k in ("packetTotalCount", "octetTotalCount")]
        f += [{"apply": [{s: [k]}, d]} for k in ("ipTotalLength", "_interPacketTimeSeconds") for s in ("min", "mean", "max", "stdev")]
        f += [{"apply": [k, d]} for k in ("tcpSynTotalCount", "tcpAckTotalCount", "tcpFinTotalCount", "_tcpCwrTotalCount")] + [{"apply": [{s: ["ipTTL"]}, d]} for s in ("min", "mean", "max", "stdev")]
    json.dump({"active_timeout": 1800, "idle_timeout": 300, "bidirectional": True, "features": f, "key_features": KEY[:5]}, open(path, "w"), indent=1)

def record(exe, sp, cap, csv):
    r = subprocess.run([exe, "run", "features", sp, "export", "csv", str(csv), "source", "libpcap", str(cap)], capture_output=True, text=True, timeout=1800)
    if r.returncode or not os.path.exists(csv): raise RuntimeError(r.stderr[-200:])
    q = pd.read_csv(csv, low_memory=False); os.remove(csv); ttl = [c for c in q if "ipTTL" in c]; return q.sort_values(KEY + [c for c in q if c not in KEY + ttl] + ttl, kind="stable").reset_index(drop=True), ttl

def one(job):
    cap, out, exe, sp = job; name = "_".join(pathlib.Path(cap).parts[-2:]); goal = out / f"{name}.pkl"
    if goal.exists(): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="gf_", dir=out)); note = []
    try:
        base = w / "base.pcap"; kept, _ = pe.keep_incoming(cap, base); sent = collections.defaultdict(list); tabs = {}
        for p, f, _ in pe.walk(base):
            if f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: sent[id(f)].append((p.t, p.ip, p.ttl, f))
        flows = [sorted(v, key=lambda x: x[0]) for v in sent.values()]
        for v, k in VERSIONS.items():
            c, n = base, 0
            if k is not None:
                c = w / f"{v}.pcap"; shutil.copyfile(base, c); todo = [x[k] for x in flows if len(x) > k]
                if todo:
                    with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                        for _, i, ttl, _ in todo: pe._set_ttl(m, i, pe.nudge(ttl)); n += 1
            q, ttl = record(exe, sp, c, w / f"{v}.csv"); tabs[v] = q; note.append(f"{v} {len(q)} rows {n} edited")
            if k is not None: os.remove(c)
        rest = [c for c in tabs["plain"] if c not in ttl]
        for v in ("p1", "p2"):
            assert tabs[v][rest].equals(tabs["plain"][rest]), f"{v}: a column other than TTL changed"
            for c in ttl: tabs["plain"][f"{v}|{c}"] = tabs[v][c].values
            note.append(f"{v} changed {int((tabs[v][ttl].fillna(-1).round(6).values != tabs['plain'][ttl].fillna(-1).round(6).values).any(1).sum())}")
        tmp = w / "t.pkl"; tabs["plain"].to_pickle(tmp); os.replace(tmp, goal); return f"{name} kept {kept}; " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:200]}"
    finally: shutil.rmtree(w, ignore_errors=True)

if __name__ == "__main__":
    exe, sp, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), pathlib.Path(sys.argv[3]).resolve(); out.mkdir(parents=True, exist_ok=True); spec(sp)
    with Pool(int(sys.argv[4]), maxtasksperchild=4) as p:
        for m in p.imap_unordered(one, [(c, out, exe, sp) for c in sys.argv[5:]]): print(time.strftime("%I:%M:%S %p"), m, flush=True)
