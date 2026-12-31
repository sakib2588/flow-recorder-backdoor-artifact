"""Adapter for ipfixprobe: run it on a capture, give one dict of named values per printed connection (IPv4 TCP)."""
import os, re, subprocess, pathlib, datetime

N = pathlib.Path(__file__).resolve().parent
BIN, PLUG = N / "src/build/src/core/ipfixprobe", N / "src/plugins"
LINE = re.compile(r" 6@(\d+\.\d+\.\d+\.\d+):(\d+)->(\d+\.\d+\.\d+\.\d+):(\d+)\s+(\d+)->(\d+)\s+(\d+)->(\d+)\s+(\d+)->(\d+)\s+(\S+?)->(\S+)\s+(.*)$")
EPOCH = datetime.datetime(1970, 1, 1)


def ms(s):
    return (datetime.datetime.fromisoformat(s) - EPOCH) // datetime.timedelta(milliseconds=1)


def records(cap, w):
    w.mkdir(parents=True, exist_ok=True)
    out = w / "out.txt"
    out.unlink(missing_ok=True)
    r = subprocess.run([str(BIN), "-L", str(PLUG), "-i", f"pcap;file={cap}", "-p", "basicplus", "-p", "phists", "-o", f"text;file={out}"],
                       capture_output=True, text=True, timeout=1800, env={**os.environ, "TZ": "UTC"})
    assert r.returncode == 0, r.stderr[-500:]
    with open(out) as f:
        for line in f:
            m = LINE.search(line.rstrip("\n"))
            if not m:
                continue
            a, sp, b, dp, pf, pr, bf, br, ff, fr, t0, t1, ext = m.groups()
            v = dict(pkts_fwd=int(pf), pkts_rev=int(pr), bytes_fwd=int(bf), bytes_rev=int(br), flags_fwd=int(ff), flags_rev=int(fr),
                     start_ms=ms(t0), end_ms=ms(t1))
            for k, x in re.findall(r"(\w+)=(\([^)]*\)|\d+)", ext):
                if x[0] == "(":
                    v.update({f"{k}{i}": int(n) for i, n in enumerate(x[1:-1].split(","))})
                else:
                    v[k] = int(x)
            yield (a, int(sp), b, int(dp)), v


def table(rec, cap, w):
    """client port -> {column: value}; ports with more than one record are left out (frozen infer.table's contract)."""
    n = {}
    for (a, sp, b, dp), v in records(pathlib.Path(cap).resolve(), pathlib.Path(w)):
        n.setdefault(sp if sp != 5555 else dp, []).append((sp, v))
    one = {p: {k: float(x) for k, x in r[0][1].items()} for p, r in n.items() if len(r) == 1 and r[0][0] != 5555}
    return one, sum(len(r) > 1 for r in n.values())
