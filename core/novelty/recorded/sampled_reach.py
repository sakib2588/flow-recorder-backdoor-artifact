"""Round 5 item 3: does a one-packet edit still reach the record under packet-sampled export, and does an ECN normalizer remove it?
Per UNSW-NB15 capture (router copy dropped as in edit_tables.py): versions plain, w1 (window, attacker packet 1), c2 (CWR, attacker packet 2), and
an ECN normalizer (CWR and ECE cleared on every attacker-sent packet) applied to plain and to c2. nProbe, 73-field template, is run at packet
sampling 1 in N for N in RATES (NPROBE_SAMPLE, recorder.py) and unsampled for the normalizer pair. Measured, per capture and rate: attacker
TCP records, how many differ from plain in any model field, kept-packet share (IN_PKTS + OUT_PKTS against unsampled), and a determinism check
(plain recorded twice at the first rate). A backdoor can act only on a record the edit reaches, so this share bounds its effect.
Checkpoint: one JSON file per capture, written to a temporary name and renamed; finished captures are skipped. usage: sampled_reach.py OUTDIR WORKERS CAPTURE..."""
import json, mmap, os, pathlib, re, shutil, sys, tempfile, time
from multiprocessing import Pool
import numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
WIDE = re.search(r'WIDE = """(.*?)"""', open(HERE / "nprobe_wide.py").read(), re.S).group(1).split(); os.environ["NPROBE_COLUMNS"] = " ".join(WIDE)
import pcapedit as pe, recorder, battery, data as dmod
ATTACKER = "175.45.176."; RATES = [int(r) for r in os.environ.get("RATES", "10,100").split(",")]
KEY = ("IPV4_SRC_ADDR", "L4_SRC_PORT", "IPV4_DST_ADDR", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS")

def rec(cap, w, tag, rate):
    if rate > 1: os.environ["NPROBE_SAMPLE"] = str(rate)
    else: os.environ.pop("NPROBE_SAMPLE", None)
    d = recorder.record(cap, w / tag); q = recorder.columns(d); shutil.rmtree(d); return q

def compare(a, b):
    """attacker TCP records of a, and how many differ from the same-key record of b in any model field"""
    ka = list(zip(*(np.asarray(a[k]).astype(str) for k in KEY))); kb = {k: i for i, k in enumerate(zip(*(np.asarray(b[k]).astype(str) for k in KEY)))}
    att = [i for i, k in enumerate(ka) if (k[0].startswith(ATTACKER) or k[2].startswith(ATTACKER)) and float(k[4]) == 6]
    cols = [c for c in a if c not in dmod.NOT_INPUT]; miss = sum(ka[i] not in kb for i in att)
    diff = sum(any(str(a[c][i]) != str(b[c][kb[ka[i]]]) for c in cols) for i in att if ka[i] in kb)
    return dict(attacker_tcp=len(att), differ=int(diff), unmatched=int(miss), rows=len(ka))

def pkts(q):
    m = np.array([(k[0].startswith(ATTACKER) or k[2].startswith(ATTACKER)) for k in zip(*(np.asarray(q[k]).astype(str) for k in KEY))])
    return int(np.asarray(q["IN_PKTS"], float)[m].sum() + np.asarray(q["OUT_PKTS"], float)[m].sum())

def one(job):
    cap, out = job; name = "_".join(pathlib.Path(cap).parts[-2:]); goal = out / f"{name}.json"
    if goal.exists(): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="sr_", dir=out))
    try:
        base = w / "base.pcap"; pe.keep_incoming(cap, base); sent = {}
        for p, f, _ in pe.walk(base):
            if f.proto == 6 and f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: x = sent.setdefault(id(f), (f, []))[1]; x.append((p.t, p.ip)); x.sort(); del x[2:]
        sent = [v[1] for v in sent.values()]; V = {}
        for v, kind, at in (("w1", "window", 0), ("c2", "cwr flag", 1)):
            c = w / f"{v}.pcap"; shutil.copyfile(base, c)
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m: V[v] = sum(battery.apply(m, kind, x[at][1], None, True) for x in sent if len(x) > at)
        for v in ("plain", "c2"):                                                    # ECN normalizer on the attacker side: clear CWR and ECE on every attacker-sent TCP packet
            src = base if v == "plain" else w / "c2.pcap"; c = w / f"{v}_norm.pcap"; shutil.copyfile(src, c); n = 0
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for p in pe.packets(c):
                    if p.src.startswith(ATTACKER) and p.proto == 6:
                        t = p.ip + (m[p.ip] & 15) * 4; f = int.from_bytes(m[t + 12:t + 14], "big")
                        if f & 0xC0: n += battery.word(m, t + 12, f & ~0xC0, t + 16)
            V[f"{v}_norm cleared"] = n
        res = dict(capture=name, edited_packets=V, rates={})
        full = rec(base, w, "plain_1", 1); P = pkts(full)
        res["normalizer"] = dict(c2_vs_plain=compare(rec(w / "c2_norm.pcap", w, "c2n", 1), rec(w / "plain_norm.pcap", w, "pn", 1)), unnormalized_c2_vs_plain=compare(rec(w / "c2.pcap", w, "c2_1", 1), full))
        for r in RATES:
            q = rec(base, w, f"plain_{r}", r); R = dict(attacker_packet_share=pkts(q) / max(P, 1))
            if r == RATES[0]: R["determinism"] = compare(rec(base, w, f"plainB_{r}", r), q)
            for v in ("w1", "c2"): R[v] = compare(rec(w / f"{v}.pcap", w, f"{v}_{r}", r), q)
            res["rates"][str(r)] = R
        res["seconds"] = round(time.time() - t0, 1); tmp = goal.with_suffix(".tmp"); tmp.write_text(json.dumps(res)); os.replace(tmp, goal)
        return f"{name} done {res['seconds']} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:300]}"
    finally: shutil.rmtree(w, ignore_errors=True)

if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1]).resolve(); out.mkdir(parents=True, exist_ok=True); recorder.wake()
    with Pool(int(sys.argv[2]), maxtasksperchild=1) as p:
        for msg in p.imap_unordered(one, [(c, out) for c in sys.argv[3:]]): print(time.strftime("%I:%M:%S %p"), msg, flush=True)
