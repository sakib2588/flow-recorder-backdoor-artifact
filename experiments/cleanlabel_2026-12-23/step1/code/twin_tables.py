"""Step 1 recordings for one training-day capture: s = attacker-started TCP flows with scrambled contents, sc2 = the same with the CWR flag on client packet 2.
Both recorders, same templates as results/recorded/edits_wide (plain and c2 are there already). Finished files are skipped.
usage: twin_tables.py GOFLOWS SPEC.json OUTDIR CAPTURE   env: NPROBE_COLUMNS, B_W (folder of the existing scripts)"""
import mmap, os, pathlib, shutil, sys, tempfile, time
sys.dont_write_bytecode = True; sys.path[:0] = [os.environ["B_W"], str(pathlib.Path(__file__).resolve().parent)]
import battery, goflows_tables as gf, pcapedit as pe, recorder, scramble
from record_all import save


def run(exe, sp, out, cap):
    out = pathlib.Path(out).resolve(); cap = pathlib.Path(cap); name = "_".join(cap.parts[-2:]); assert name.startswith("22-1"), "training day only"
    goal = {(v, r): out / v / f"{name}.{r}" for v in ("s", "sc2") for r in ("npz", "pkl")}; [g.parent.mkdir(parents=True, exist_ok=True) for g in goal.values()]
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    if shutil.disk_usage(out).free < 15e9: raise SystemExit("under 15 GB free, not started")
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="tw_", dir=out)); note = []
    try:
        base = w / "s.pcap"; pe.keep_incoming(cap, base); fl = scramble.flows(base, "175.45.176."); n, by, skip = scramble.scramble(base, fl); note.append(f"flows {len(fl)} packets {n} bytes {by} left alone {skip}")
        for v in ("s", "sc2"):
            k = 0
            if v == "sc2":
                with open(base, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                    for _, _, c in fl:
                        if len(c) > 1: k += battery.apply(m, "cwr flag", c[1], None, True)
            if not goal[v, "npz"].exists(): d = recorder.record(base, w / v); q = recorder.columns(d); save(q, goal[v, "npz"]); shutil.rmtree(d); note.append(f"{v} nProbe {len(q['PROTOCOL'])}")
            if not goal[v, "pkl"].exists(): q, _ = gf.record(exe, sp, base, w / f"{v}.csv"); q.to_pickle(w / "t.pkl"); os.replace(w / "t.pkl", goal[v, "pkl"]); note.append(f"{v} go-flows {len(q)}")
            note.append(f"{v} flagged {k}")
        return f"{name} " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    finally: shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__": print(time.strftime("%I:%M:%S %p"), run(*sys.argv[1:5]), flush=True)
