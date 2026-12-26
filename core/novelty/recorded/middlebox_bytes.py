"""Round 5 realism: two common middlebox rewrites, applied to every attacker-sent packet after the trigger edit (and after k forwarding hops):
a TTL normalizer that sets the TTL to 64 (as the Linux TTL target with --ttl-set does) and a DSCP remarker that sets DSCP to 0 and keeps ECN.
Per UNSW-NB15 capture (router copy dropped as in edit_tables.py): versions p1, p2 (TTL edit on attacker packet 1 or 2), hop1 and hop4 (every
attacker TTL lowered by k), dscp_all (DSCP edit on every attacker packet). Measured: attacker packets whose bytes differ from plain before the
middlebox, and whether the capture is byte-identical to plain after the same middlebox. Byte-identical captures give identical records in any
recorder; one capture is also recorded with nProbe (73 fields) as a check. Checkpoint: one JSON per capture, temp name then rename.
usage: middlebox_bytes.py OUTDIR WORKERS CAPTURE..."""
import filecmp, json, mmap, os, pathlib, re, shutil, sys, tempfile, time
from multiprocessing import Pool
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import pcapedit as pe, battery
ATTACKER = "175.45.176."

def rewrite(path, how, k=0):
    """apply to every attacker-sent packet: lower TTL by k, set TTL 64, or set DSCP 0; returns packets changed"""
    n = 0
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for p in pe.packets(path):
            if not p.src.startswith(ATTACKER): continue
            if how == "hop": pe._set_ttl(m, p.ip, max(1, p.ttl - k)); n += 1
            elif how == "ttl64":
                if m[p.ip + 8] != 64: pe._set_ttl(m, p.ip, 64); n += 1
            elif how == "dscp0": n += battery.word(m, p.ip, m[p.ip] << 8 | (m[p.ip + 1] & 0x03), p.ip + 10)
            elif how == "dscp_edit": n += battery.apply(m, "dscp", p.ip, None, False)
    return n

def differ_packets(a, b):
    return sum(x != y for x, y in zip((bytes(r[0][r[2]:r[2] + r[3]]) for r in pe.frames(a)), (bytes(r[0][r[2]:r[2] + r[3]]) for r in pe.frames(b))))

def one(job):
    cap, out = job; name = "_".join(pathlib.Path(cap).parts[-2:]); goal = out / f"{name}.json"
    if goal.exists(): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="mb_", dir=out))
    try:
        base = w / "base.pcap"; pe.keep_incoming(cap, base); sent = {}
        for p, f, _ in pe.walk(base):
            if f.proto == 6 and f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: x = sent.setdefault(id(f), (f, []))[1]; x.append((p.t, p.ip)); x.sort(); del x[2:]
        sent = [v[1] for v in sent.values()]; res = dict(capture=name, versions={})
        for mb in ("ttl64", "dscp0"):
            c = w / f"plain_{mb}.pcap"; shutil.copyfile(base, c); res[f"plain {mb} packets rewritten"] = rewrite(c, mb)
        for v in ("p1", "p2", "hop1", "hop4", "dscp_all"):
            c = w / f"{v}.pcap"; shutil.copyfile(base, c)
            if v in ("p1", "p2"):
                with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m: e = sum(battery.apply(m, "ttl", x[int(v[1]) - 1][1], None, True) for x in sent if len(x) >= int(v[1]))
            elif v.startswith("hop"): e = rewrite(c, "hop", int(v[3:]))
            else: e = rewrite(c, "dscp_edit")
            before = differ_packets(c, base); mb = "dscp0" if v == "dscp_all" else "ttl64"; rewrite(c, mb)
            res["versions"][v] = dict(edited_packets=int(e), differ_before=int(before), middlebox=mb, identical_after=filecmp.cmp(c, w / f"plain_{mb}.pcap", shallow=False))
            if v != "p2": os.remove(c)
        if os.environ.get("CHECK_RECORD") == "1":                                # one capture: confirm with nProbe that identical bytes give identical records
            re_ = re.search(r'WIDE = """(.*?)"""', open(HERE / "nprobe_wide.py").read(), re.S).group(1).split(); os.environ["NPROBE_COLUMNS"] = " ".join(re_)
            import importlib, recorder; importlib.reload(recorder)
            q = {}
            for t, c in (("p2", w / "p2.pcap"), ("plain", w / "plain_ttl64.pcap")):
                d = recorder.record(c, w / f"r_{t}"); q[t] = recorder.columns(d); shutil.rmtree(d)
            res["nprobe_check"] = dict(rows=len(q["plain"]["PROTOCOL"]), identical=all(list(map(str, q["p2"][k])) == list(map(str, q["plain"][k])) for k in q["plain"]))
        res["seconds"] = round(time.time() - t0, 1); tmp = goal.with_suffix(".tmp"); tmp.write_text(json.dumps(res)); os.replace(tmp, goal)
        return f"{name} done {res['seconds']} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:300]}"
    finally: shutil.rmtree(w, ignore_errors=True)

if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1]).resolve(); out.mkdir(parents=True, exist_ok=True)
    with Pool(int(sys.argv[2]), maxtasksperchild=1) as p:
        for msg in p.imap_unordered(one, [(c, out) for c in sys.argv[3:]]): print(time.strftime("%I:%M:%S %p"), msg, flush=True)
