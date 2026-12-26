"""DOUBLED variant: record every capture as published (every packet twice); the router copy of an edited packet gets the same TTL change. Original docstring: for every capture record it three times: untouched, with the published TTL change on packet 1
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

def twins(cap, base):
    """ip offset in the one-copy file -> (ip offset in the original, ip offset of the router copy in the original or None)"""
    rows = []; waiting = collections.defaultdict(list); pos = 24
    for m, t, d, n, size, link in pe.frames(cap):
        out_copy = m[d + 1] == 4 and m[d] == 0; rel = 16
        if m[d + 14:d + 16] == b"\x81\x00": rel = 20
        ip = d + rel; key = None
        if n >= rel + 20 and m[ip] >> 4 == 4:
            end = min(d + n, ip + (m[ip + 2] << 8 | m[ip + 3])); b = bytearray(m[ip:end]); b[8] = 0; b[10:12] = b"\0\0"; key = bytes(b)
        if out_copy:
            q = waiting.get(key)
            while q and t - q[0][0] > 0.01: q.pop(0)
            if q: rows[q.pop(0)[1]][2] = ip
        else:
            if key is not None: waiting[key].append((t, len(rows)))
            rows.append([pos + 16 + rel, ip, None]); pos += 16 + n
    return {a: (b, c) for a, b, c in rows}

def one(job):
    cap, out = job; name = "_".join(pathlib.Path(cap).parts[-2:]); goal = {v: out / v / f"{name}.npz" for v in VERSIONS}
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="tab_", dir=out)); note = []
    try:
        base = w / "base.pcap"; kept, dropped = pe.keep_incoming(cap, base); sent = collections.defaultdict(list)
        for p, f, _ in pe.walk(base):
            if f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: sent[id(f)].append((p.t, p.ip, p.ttl, f))
        flows = [sorted(v, key=lambda x: x[0]) for v in sent.values()]; twin = twins(cap, base); want = found = 0
        for v, k in VERSIONS.items():
            c, n = pathlib.Path(cap), 0
            if k is not None or HOP:
                c = w / f"{v}.pcap"; shutil.copyfile(cap, c); todo = []
            if k is not None:
                todo = [x[k] for x in flows if len(x) > k]
                if todo:
                    with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                        for _, i, ttl, _ in todo:
                            a, b = twin[i]; assert m[a + 8] == ttl, "offset mismatch"; new = pe.nudge(ttl); pe._set_ttl(m, a, new); n += 1; want += 1
                            if b is not None: pe._set_ttl(m, b, max(1, m[b + 8] + new - ttl)); found += 1
            if HOP: note.append(f"{v} hop {HOP} expiring {lower_attacker_ttl(c, HOP)}")
            d = recorder.record(c, w / v); q = recorder.columns(d); save(q, goal[v]); shutil.rmtree(d); note.append(f"{v} {len(q['PROTOCOL'])} rows {n} edited")
            if c != pathlib.Path(cap): os.remove(c)
        return f"{name} kept {kept} dropped {dropped} copies {found} of {want}; " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:200]}"
    finally: shutil.rmtree(w, ignore_errors=True)

if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1]).resolve(); [(out / v).mkdir(parents=True, exist_ok=True) for v in VERSIONS]; recorder.wake()
    with Pool(int(sys.argv[2]), maxtasksperchild=4) as p:
        for m in p.imap_unordered(one, [(c, out) for c in sys.argv[3:]]): print(time.strftime("%I:%M:%S %p"), m, flush=True)
