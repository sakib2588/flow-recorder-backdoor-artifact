"""Record one test-day capture for the three arms with nProbe. Finished files are skipped. usage: record_arms.py OUTDIR CAPTURE   env NPROBE_COLUMNS, B_W"""
import os, pathlib, shutil, sys, tempfile, time
sys.dont_write_bytecode = True; sys.path[:0] = [os.environ["B_W"], str(pathlib.Path(__file__).resolve().parent)]
import accecn_edit as A, pcapedit as pe, recorder
from record_all import save
out, cap = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]); name = "_".join(cap.parts[-2:]); assert name.startswith("17-2"); t0 = time.time(); note = []
goal = {a: out / a / f"{name}.npz" for a in A.ARMS}; [g.parent.mkdir(parents=True, exist_ok=True) for g in goal.values()]
if all(g.exists() for g in goal.values()): print(name, "already done"); sys.exit()
scr = os.environ["SCRATCH"]
if shutil.disk_usage(scr).free < 7e9: raise SystemExit("under 7 GB free, not started")
w = pathlib.Path(tempfile.mkdtemp(prefix="ae_", dir=scr))
try:
    base = w / "base.pcap"; pe.keep_incoming(cap, base)
    for a in A.ARMS:
        c = w / "arm.pcap"; shutil.copyfile(base, c); r = A.edit(c, "175.45.176.", a); d = recorder.record(c, w / a); q = recorder.columns(d); save(q, goal[a]); shutil.rmtree(d); note.append(f"{a} flows {r[0]} packets {r[1]} rows {len(q['PROTOCOL'])}")
    print(time.strftime("%I:%M:%S %p"), name, "; ".join(note), f"{time.time()-t0:.0f} s", flush=True)
finally: shutil.rmtree(w, ignore_errors=True)
