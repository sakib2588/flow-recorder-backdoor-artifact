"""One big capture, the same edited packets, two recorders. Works on ONE copy: edit packet 1 of every attacker-started flow, record with nProbe and
go-flows, put the old bytes back, edit packet 2, record again. The source capture is only read. Finished outputs are skipped.
usage: two_recorders.py CAPTURE OUTDIR GOFLOWS SPEC.json ATTACKER_PREFIX"""
import collections, mmap, pathlib, shutil, sys, time, numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import pcapedit as pe, recorder, goflows_tables as gf
from record_all import save
cap, out, exe, sp, who = sys.argv[1], pathlib.Path(sys.argv[2]).resolve(), *sys.argv[3:6]; name = pathlib.Path(cap).stem; out.mkdir(parents=True, exist_ok=True)
say = lambda *a: print(time.strftime("%I:%M:%S %p"), name, *a, flush=True); goal = {(v, r): out / f"{name}.{v}.{r}" for v in ("plain", "p1", "p2") for r in ("npz", "pkl")}
if all(g.exists() for g in goal.values()): say("already done"); sys.exit()
free = shutil.disk_usage(out).free; need = pathlib.Path(cap).stat().st_size; assert free > need + 12e9, f"not enough disk: {free}"
w = out / f"work_{name}"; w.mkdir(); gf.spec(sp)
try:
    c = w / "copy.pcap"; shutil.copyfile(cap, c); say("copied"); sent = {}
    for p, f, _ in pe.walk(c):                                                      # keep only the first two packets of each chosen flow, so memory stays small
        if f.src.startswith(who) and p.src == f.src and p.sport == f.sport:
            v = sent.setdefault(id(f), [f, []]); v[1].append((p.t, p.ip, p.ttl)); v[1].sort(); del v[1][2:]
    say("attacker-started flows", len(sent), "with 2 or more packets", sum(len(v[1]) > 1 for v in sent.values())); recorder.wake()
    for v, k in (("plain", None), ("p1", 0), ("p2", 1)):
        todo = [] if k is None else [(x[1][k][1], x[1][k][2]) for x in sent.values() if len(x[1]) > k]; old = []
        if todo:
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for i, ttl in todo: old.append((i, m[i:i + 20])); pe._set_ttl(m, i, pe.nudge(ttl))
        if not goal[v, "npz"].exists(): d = recorder.record(c, w / v); q = recorder.columns(d); save(q, goal[v, "npz"]); shutil.rmtree(d); say(v, "nProbe rows", len(q["PROTOCOL"]), "edited", len(todo)); del q
        if not goal[v, "pkl"].exists(): q, _ = gf.record(exe, sp, c, w / f"{v}.csv"); q.to_pickle(w / "t.pkl"); (w / "t.pkl").replace(goal[v, "pkl"]); say(v, "go-flows rows", len(q), "edited", len(todo)); del q
        if old:
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for i, b in old: m[i:i + 20] = b
finally: shutil.rmtree(w, ignore_errors=True)
