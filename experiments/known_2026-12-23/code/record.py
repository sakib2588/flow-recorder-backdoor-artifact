"""Record the made-up capture with one recorder and keep the raw output. usage: record.py nprobe46|nprobe73|goflows|argus CAPTURE OUT.jsonl [EXE]"""
import json, os, pathlib, shutil, subprocess, sys, tempfile
H = pathlib.Path(__file__).resolve().parent; kind, cap, out = sys.argv[1], str(pathlib.Path(sys.argv[2]).resolve()), pathlib.Path(sys.argv[3]).resolve(); assert not out.exists(), "output exists"
if kind == "nprobe73": os.environ["NPROBE_COLUMNS"] = (H / "nprobe_wide_fields.txt").read_text().strip()
if kind.startswith("nprobe"):
    import recorder as rc; rc.wake(); d = rc.record(cap, str(out) + ".raw"); rows = [json.loads(l) for g in sorted(pathlib.Path(d).rglob("*.flows")) for l in open(g) if l.strip()]; assert len(rc.COLUMNS) == (73 if kind == "nprobe73" else 44), len(rc.COLUMNS)
elif kind == "goflows":
    import goflows_tables as gf; w = pathlib.Path(tempfile.mkdtemp(prefix="kn_")); gf.spec(str(w / "caia.json")); q, _ = gf.record(sys.argv[4], str(w / "caia.json"), cap, w / "w.csv"); rows = json.loads(q.to_json(orient="records")); shutil.rmtree(w)
else:                                                                                      # the same fields and commands as battery.py
    F = "stime saddr sport daddr dport proto state dur spkts dpkts sbytes dbytes sttl dttl stos dtos swin dwin stcpb dtcpb smeansz dmeansz sintpkt dintpkt sjit djit sloss dloss".split(); e = pathlib.Path(sys.argv[4]).resolve()
    w = pathlib.Path(tempfile.mkdtemp(prefix="kn_")); (w / "in.pcap").symlink_to(cap); subprocess.run([str(e / "argus"), "-r", "in.pcap", "-w", "o.argus"], cwd=w, check=True, capture_output=True, timeout=300)
    r = subprocess.run([str(e / "ra"), "-r", "o.argus", "-n", "-c", ",", "-s", *F], cwd=w, check=True, capture_output=True, text=True, timeout=300).stdout.splitlines(); rows = [dict(zip(F, l.split(","))) for l in r[1:]]; shutil.rmtree(w)
with open(out, "x") as f: f.writelines(json.dumps(r) + "\n" for r in rows)
print(kind, len(rows), "records")
