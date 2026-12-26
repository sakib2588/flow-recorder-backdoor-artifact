"""CIC-IDS-2017, C5 replication (plan item W4): record every labelled day with nProbe's WIDE template (the 73 fields of nprobe_wide.py) twice,
untouched and with the CWR flag set on packet 2 of every attacker-started TCP flow (c2), then build one training file for edit_attack.py:
X (untouched), E_c2 (same rows from the edited packets), labels, day split, start time, carrier. Label rule, train/test coin and input columns are
the ones of cic_build.py (its definitions are executed from that file, so the two can never drift apart). Works on ONE copy of each day's capture
(the source is only read); checksums kept right (battery.apply, RFC 1624). Checkpoints: one table per day and version, one built part per day, each
written to a temporary name and renamed; finished ones are skipped on restart. EXPLORATORY until the frozen seeds are scored.
usage: cic_wide.py PCAPDIR LABELS.zip OUTDIR [DAY ...]"""
import mmap, os, pathlib, shutil, sys, time, numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import re; WIDE = re.search(r'WIDE = """(.*?)"""', open(HERE / "nprobe_wide.py").read(), re.S).group(1).split()   # the wide template, read as text (importing that script would run it)
os.environ["NPROBE_COLUMNS"] = " ".join(WIDE)
import recorder, pcapedit as pe, battery, data as dmod
from record_all import save as save_table
assert recorder.COLUMNS == WIDE and len(WIDE) == 73, "wide template not active"
ns = {}; exec(open(HERE / "cic_build.py").read().split("\ncic, zp, out =")[0], ns)   # CSV, ATT, epoch, index, label, canon exactly as in cic_build.py
CSV, ATT, index, label, canon = ns["CSV"], ns["ATT"], ns["index"], ns["label"], ns["canon"]
coin = lambda t: (np.random.default_rng([0, int(t // 300000)]).random() < 0.5)        # copied from cic_build.py: same 5-minute block, same side
MAY = ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS",
       "RETRANSMITTED_IN_BYTES", "RETRANSMITTED_IN_PKTS", "ICMP_TYPE"]   # fields c2 may change; the last three: measured on 3 CIC Tuesday rows (2026-12-20), not in the UNSW battery
FP = "cicwide-v4|" + ns.get("FP", "v2-labelrule-shift10800-lo-30-hi90-coin0-block300000") + "|c2=cwr@2|" + str(len(recorder.COLUMNS))
say = lambda *a: print(time.strftime("%I:%M:%S %p"), *a, flush=True)
HOP = int(os.environ.get("HOP", "0"))   # 2026-12-21: every attacker-sent packet loses HOP from its TTL before recording (same model as edit_tables.py, backed by live_path.py)
if HOP: FP += f"|hop{HOP}"
TTLSET = int(os.environ.get("TTLSET", "0"))   # 2026-12-21 causal test: every attacker-sent packet gets TTL = TTLSET - HOP before recording (0 = keep recorded TTL)
if TTLSET: FP += f"|ttlset{TTLSET}"

def record_day(pcaps, day, out):
    goal = {v: out / "tables" / f"{day}.{v}.npz" for v in ("plain", "c2")}
    if all(g.exists() for g in goal.values()): say(day, "tables already done"); return
    cap = pathlib.Path(pcaps) / f"{day}.pcap"; w = out / f"work_{day}"; shutil.rmtree(w, ignore_errors=True); w.mkdir(parents=True)
    assert shutil.disk_usage(out).free > cap.stat().st_size + 12e9, "not enough disk"
    try:
        c = w / "copy.pcap"; shutil.copyfile(cap, c); sent = {}
        if HOP or TTLSET:
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                low = dead = 0
                for p in pe.packets(c):
                    if p.src.startswith(ATT): low += 1; dead += p.ttl <= HOP; pe._set_ttl(m, p.ip, max(1, (TTLSET or p.ttl) - HOP))
            say(day, "hop", HOP, "ttlset", TTLSET, "attacker packets lowered", low, "would expire", dead)
        for p, f, _ in pe.walk(c):                                                   # the two earliest attacker-sent packets of each TCP flow it started
            if f.proto == 6 and f.src.startswith(ATT) and p.src == f.src and p.sport == f.sport:
                x = sent.setdefault(id(f), (f, []))[1]; x.append((p.t, p.ip)); x.sort(); del x[2:]     # keep f alive: a freed flow's id can be reused
        two = [x[1][1][1] for x in sent.values() if len(x[1]) > 1]; say(day, "attacker TCP flows", len(sent), "with 2+ attacker packets", len(two))
        for v in ("plain", "c2"):
            if v == "c2":
                with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m: n = sum(battery.apply(m, "cwr flag", i, None, True) for i in two)
                say(day, "c2 packets changed", n, "of", len(two))
            if not goal[v].exists():
                d = recorder.record(c, w / v); q = recorder.columns(d); save_table(q, goal[v])                    # save_table writes a temporary file and renames it
                shutil.rmtree(d); say(day, v, "nProbe rows", len(q["PROTOCOL"])); del q
    finally: shutil.rmtree(w, ignore_errors=True)

def build_day(day, out, ix_zip):
    part = out / "parts" / f"{day}.npz"
    try:
        if str(np.load(part)["fp"]) == FP: say(day, "part already built"); return
    except (OSError, KeyError, ValueError): pass
    load = lambda v: (lambda f: canon({k: f[k] for k in f.files}, MAY))(np.load(out / "tables" / f"{day}.{v}.npz"))
    q, e = load("plain"), load("c2"); edited = ((q["IPV4_SRC_ADDR"].astype(str) == ATT) | (q["IPV4_DST_ADDR"].astype(str) == ATT)) & (np.asarray(q["PROTOCOL"]).astype(float) == 6)   # nProbe may record an edited flow reversed
    diff = {k: q[k] != e[k] for k in q if k not in MAY and not np.array_equal(q[k], e[k])}
    off = {k: int((d & ~edited).sum()) for k, d in diff.items() if (d & ~edited).any()}   # a change on a flow the edit never touched = misaligned rows
    assert not off, (day, "rows the edit never touched differ", off)
    if diff: say(day, "edit also reached (edited flows only):", {k: int(d.sum()) for k, d in diff.items()})
    s = lambda v: [str(int(float(u))) for u in v]; ix = index(ix_zip, CSV[day])
    L = label(ix, q["IPV4_SRC_ADDR"].astype(str), s(q["L4_SRC_PORT"]), q["IPV4_DST_ADDR"].astype(str), s(q["L4_DST_PORT"]), s(q["PROTOCOL"]), q["FLOW_START_MILLISECONDS"] // 1000)
    keep = ~np.isin(L, ["ambiguous", "unmatched"]); cols = [k for k in q if k not in dmod.NOT_INPUT]
    X = np.stack([np.asarray(q[k], dtype=np.float32)[keep] for k in cols], 1); E = np.stack([np.asarray(e[k], dtype=np.float32)[keep] for k in cols], 1)
    t = np.asarray(q["FLOW_START_MILLISECONDS"], dtype=np.float64)[keep]; side = np.array([coin(u) for u in t])
    car = (q["IPV4_SRC_ADDR"].astype(str)[keep] == ATT) & (np.asarray(q["PROTOCOL"])[keep].astype(float) == 6)
    ch = {k: int((X[:, j] != E[:, j]).sum()) for j, k in enumerate(cols) if (X[:, j] != E[:, j]).any()}
    say(day, "rows kept", int(keep.sum()), "carriers", int(car.sum()), "rows changed per field", ch)
    part.parent.mkdir(parents=True, exist_ok=True); tmp = part.with_suffix(".tmp.npz")
    with open(tmp, "wb") as fh: np.savez(fh, fp=np.array(FP), X=X, E=E, y=L[keep], d=np.where(side, 1, 2).astype(np.int8), t=t, car=car, cols=np.array(cols))
    os.replace(tmp, part)

if __name__ == "__main__":
    pcaps, zp, out = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve(); days = sys.argv[4:] or list(CSV)
    out.joinpath("tables").mkdir(parents=True, exist_ok=True); recorder.wake()
    for day in days: record_day(pcaps, day, out); build_day(day, out, zp)
    if set(days) == set(CSV):
        ps = [np.load(out / "parts" / f"{day}.npz") for day in CSV]; cols = [list(p["cols"]) for p in ps]; assert all(c == cols[0] for c in cols)
        y = np.concatenate([p["y"] for p in ps]); y = np.where(y == "BENIGN", "Benign", y); names, code = np.unique(y, return_inverse=True); d = np.concatenate([p["d"] for p in ps])
        tmp = out / "cic_wide_nprobe.tmp.npz"
        np.savez(tmp, X=np.concatenate([p["X"] for p in ps]), E_c2=np.concatenate([p["E"] for p in ps]), y=code.astype(np.int16), names=names, cols=np.array(cols[0]),
                 time=np.concatenate([p["t"] for p in ps]), day=d, carrier=np.concatenate([p["car"] for p in ps]))
        os.replace(tmp, out / "cic_wide_nprobe.npz")
        say("built", out / "cic_wide_nprobe.npz", "rows", len(y), {n: (int(((code == i) & (d == 1)).sum()), int(((code == i) & (d == 2)).sum())) for i, n in enumerate(names)})
