"""usage: record.py nfpcapd|tstat DIR OUT.json WORKDIR [plain]   records the plain capture twice and the 21 edited ones, counts as battery.py does. Not part of the freeze, it only records."""
import collections, gzip, json, pathlib, re, shutil, subprocess, sys, time
D = pathlib.Path(__file__).resolve().parent.parent
def go(*a, **k): r = subprocess.run(["nice", "-n", "10", *map(str, a)], capture_output=True, text=True, timeout=600, **k); assert r.returncode == 0, (r.returncode, r.stderr[-500:], r.stdout[-300:]); return r.stdout
def fresh(p):
    o = w / "o"; shutil.rmtree(o, ignore_errors=True); o.mkdir(); (w / "in.pcap").unlink(missing_ok=True); (w / "in.pcap").symlink_to(p.resolve()); return o
def nfpcapd(p):
    o = fresh(p); go(D / "prefix/bin/nfpcapd", "-r", "in.pcap", "-w", "o", "-e", "120,60", "-o", "fat", cwd=w); c = collections.Counter()
    for f in sorted(x.resolve() for x in o.rglob("nfcapd.*") if x.is_file()): c.update(re.sub(r'"cnt":\d+,',"",l) for l in go(D / "prefix/bin/nfdump", "-r", f, "-q", "-o", "ndjson", cwd=w).splitlines() if l.startswith("{"))
    return c
def tstat(p):
    o = fresh(p); go(D / "src_tstat/tstat/tstat", "-s", "o", "in.pcap", cwd=w); c = collections.Counter(); n = 0
    for f in o.rglob("log_tcp_*complete*"):
        t = (gzip.open(f, "rt") if f.suffix == ".gz" else open(f)).read().splitlines(); n += 1; c.update(f.name.split(".")[0] + " " + l for l in t if not l.startswith("#"))
    assert n == 2, [str(x) for x in o.rglob("*")]; return c
if __name__ == "__main__":
    table = {"nfpcapd": nfpcapd, "tstat": tstat}[sys.argv[1]]; d, out, w = map(pathlib.Path, sys.argv[2:5]); w.mkdir(parents=True, exist_ok=True)
    t = time.time(); p = table(d / "plain.pcap"); res = {"recorder": sys.argv[1], "rows": sum(p.values()), "no edit, recorded again": sum((table(d / "plain.pcap") - p).values())}; print("records", res["rows"], "again", res["no edit, recorded again"], "seconds for two recordings", round(time.time() - t, 1), flush=True)
    if len(sys.argv) > 5: print(next(iter(p))); sys.exit()
    for e, n in json.load(open(d / "edits.json"))["edited"].items(): res[e] = [sum((table(d / f"{e}.pcap") - p).values()), n]
    json.dump(res, open(out, "w"), indent=1); print("recorded, not shown, seconds", round(time.time() - t))
