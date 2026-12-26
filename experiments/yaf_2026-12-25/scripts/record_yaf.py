"""usage: record_yaf.py DIR OUT.json WORKDIR [plain]   records the plain capture twice and the 21 edited ones with YAF, counts as battery.py does. Not part of the freeze, it only records."""
import collections, json, pathlib, re, subprocess, sys, time
D = pathlib.Path(__file__).resolve().parent.parent
def table(p):
    (w / "in.pcap").unlink(missing_ok=True); (w / "in.pcap").symlink_to(p.resolve()); o = w / "o.yaf"; o.unlink(missing_ok=True)
    r = subprocess.run(["nice", "-n", "10", str(D / "prefix/bin/yaf"), "--in", "in.pcap", "--out", "o.yaf", "--idle-timeout", "60", "--active-timeout", "120", "--no-stats"], cwd=w, capture_output=True, text=True, timeout=600); assert r.returncode == 0 and o.stat().st_size, r.stderr[-400:]
    t = subprocess.run(["nice", "-n", "10", str(D / "prefix/bin/ipfixDump"), "--yaf", "--data", "--in", "o.yaf"], cwd=w, capture_output=True, text=True, timeout=600); assert t.returncode == 0, t.stderr[-400:]
    return collections.Counter(parse(t.stdout))
def parse(s):
    """One string per data record: every printed field, without the counters of the dump itself."""
    s = re.sub(r"(?m)^export time:.*$|^observation domain.*$|^message length.*$|^--- Message Header ---$|^\*\*\*.*$", "", s); b = re.split(r"(?m)^--- data record \d+ ---.*$|^--- data record ---.*$", s)[1:]
    b = ["\n".join(x.strip() for x in y.split("\n") if x.strip()) for y in b]; return [y for y in b if "sourceTransportPort" in y or "protocolIdentifier" in y]
if __name__ == "__main__":
    d, out, w = map(pathlib.Path, sys.argv[1:4]); w.mkdir(parents=True, exist_ok=True)
    t = time.time(); p = table(d / "plain.pcap"); res = {"recorder": "yaf 2.19.3", "rows": sum(p.values()), "no edit, recorded again": sum((table(d / "plain.pcap") - p).values())}; one = time.time() - t; print("records", res["rows"], "again", res["no edit, recorded again"], "seconds for two recordings", round(one, 1), flush=True)
    if len(sys.argv) > 4: print(next(iter(p))); sys.exit()
    for e, n in json.load(open(d / "edits.json"))["edited"].items(): res[e] = [sum((table(d / f"{e}.pcap") - p).values()), n]
    json.dump(res, open(out, "w"), indent=1); print("recorded, not shown, seconds", round(time.time() - t))
