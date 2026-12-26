"""Study B: harmless flows that carry the trigger. For one TRAINING-day capture, every TCP flow that neither starts nor ends at the attacker is edited, and nProbe records it:
c2  = CWR flag on its 2nd client packet;  h = every client packet sent with the attacker machine's TTL (255 for 2 of 3 flows, 63 for the rest, fixed by a hash of the flow);
hc2 = both. The untouched recording is the existing plain table. One copy of each packet, checksums kept right, as in edit_tables.py. Finished files are skipped.
usage: benign_tables.py OUTDIR CAPTURE   env: NPROBE_COLUMNS as for the wide tables, B_W (folder of the existing scripts)"""
import mmap, os, pathlib, shutil, sys, tempfile, time, zlib
sys.dont_write_bytecode = True; sys.path.insert(0, os.environ.get("B_W", str(pathlib.Path(__file__).resolve().parents[1] / "recorded")))
import pcapedit as pe, battery
ATTACKER = "175.45.176."; VERSIONS = {"c2": (False, True), "h": (True, False), "hc2": (True, True)}


def host_ttl(f): return 255 if zlib.crc32(f"{f.src}|{f.sport}|{f.dst}|{f.dport}".encode()) % 3 else 63


def choose(base):
    """One (new TTL, time-ordered offsets of the client's packets) per harmless TCP flow."""
    sent = {}
    for p, f, _ in pe.walk(base):
        if f.proto == 6 and not f.src.startswith(ATTACKER) and not f.dst.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: sent.setdefault(id(f), (f, []))[1].append((p.t, p.ip))
    return [(host_ttl(f), [i for _, i in sorted(x)]) for f, x in sent.values()]


def edit(path, flows, host, flag):
    n = 0
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for ttl, x in flows:
            if host:
                for i in x: pe._set_ttl(m, i, ttl)
            if flag and len(x) > 1: n += battery.apply(m, "cwr flag", x[1], None, True)
    return n


def run(out, capture):
    import recorder; from record_all import save
    out, capture = pathlib.Path(out).resolve(), pathlib.Path(capture); name = "_".join(capture.parts[-2:]); assert name.startswith("22-1"), "training day only"
    goal = {v: out / v / f"{name}.npz" for v in VERSIONS}
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    for v in VERSIONS: (out / v).mkdir(parents=True, exist_ok=True)
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="bt_", dir=out)); note = []
    try:
        base = w / "base.pcap"; pe.keep_incoming(capture, base); flows = choose(base)
        for v, (host, flag) in VERSIONS.items():
            if goal[v].exists(): continue
            c = w / f"{v}.pcap"; shutil.copyfile(base, c); n = edit(c, flows, host, flag); d = recorder.record(c, w / v); q = recorder.columns(d); save(q, goal[v]); shutil.rmtree(d); os.remove(c); note.append(f"{v} flagged {n} rows {len(q['PROTOCOL'])}")
        return f"{name} harmless TCP flows {len(flows)}; " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    finally: shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__": print(time.strftime("%I:%M:%S %p"), run(*sys.argv[1:3]), flush=True)
