"""UNSW-NB15: for every capture keep one copy of each packet, then record it three times: untouched, with the published TTL change on packet 1
of every attacker-started flow, and with the same change on packet 2. One saved table per capture and version; finished ones are skipped.
usage: make_tables.py OUTDIR WORKERS CAPTURE..."""
import collections, mmap, os, pathlib, shutil, sys, tempfile, time, numpy as np
from multiprocessing import Pool
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import pcapedit as pe, recorder
from record_all import save
ATTACKER = "175.45.176."; VERSIONS = {"plain": None, "p1": 0, "p2": 1}
HOP = int(os.environ.get("HOP", "0"))   # 2026-12-21: attacker HOP routed hops away; the live path (live_path.py) shows forwarding lowers TTL by 1 per hop and changes nothing else


def lower_attacker_ttl(path, k):
    """every packet the attacker sent loses k from its TTL, after the edit (the edit happens at the sender, the path comes after); returns packets that would expire"""
    expire = 0
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for p in pe.packets(path):
            if p.src.startswith(ATTACKER): expire += p.ttl <= k; pe._set_ttl(m, p.ip, max(1, p.ttl - k))
    return expire

def one(job):
    cap, out = job; name = "_".join(pathlib.Path(cap).parts[-2:]); goal = {v: out / v / f"{name}.npz" for v in VERSIONS}
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="tab_", dir=out)); note = []
    try:
        base = w / "base.pcap"; kept, dropped = pe.keep_incoming(cap, base); sent = collections.defaultdict(list)
        for p, f, _ in pe.walk(base):
            if f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: sent[id(f)].append((p.t, p.ip, p.ttl, f))
        flows = [sorted(v, key=lambda x: x[0]) for v in sent.values()]
        for v, k in VERSIONS.items():
            c, n = base, 0
            if k is not None or HOP:
                c = w / f"{v}.pcap"; shutil.copyfile(base, c); todo = []
            if k is not None:
                todo = [x[k] for x in flows if len(x) > k]
                if todo:
                    with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                        for _, i, ttl, _ in todo: pe._set_ttl(m, i, pe.nudge(ttl)); n += 1
            if HOP: note.append(f"{v} hop {HOP} expiring {lower_attacker_ttl(c, HOP)}")
            d = recorder.record(c, w / v); q = recorder.columns(d); save(q, goal[v]); shutil.rmtree(d); note.append(f"{v} {len(q['PROTOCOL'])} rows {n} edited")
            if c != base: os.remove(c)
        return f"{name} kept {kept} dropped {dropped}; " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:200]}"
    finally: shutil.rmtree(w, ignore_errors=True)

if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1]).resolve(); [(out / v).mkdir(parents=True, exist_ok=True) for v in VERSIONS]; recorder.wake()
    with Pool(int(sys.argv[2]), maxtasksperchild=4) as p:
        for m in p.imap_unordered(one, [(c, out) for c in sys.argv[3:]]): print(time.strftime("%I:%M:%S %p"), m, flush=True)
