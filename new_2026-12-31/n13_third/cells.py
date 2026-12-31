"""N13 adapter check: every raw cell the adapter turned into nan, by distinct text."""
import subprocess, os, collections, ex
for cap in (ex.S / "r3/train.pcap", ex.CAP / "ctu20.pcap"):
    out = subprocess.run([str(ex.H / "tcptrace"), "-l", "--csv", "-n", str(cap)], capture_output=True, text=True, env={**os.environ, "LD_LIBRARY_PATH": str(ex.H / "lib")}).stdout.splitlines()
    at = next(i for i, l in enumerate(out) if l.startswith("conn_#,")); names = [x.strip() for x in out[at].split(",") if x.strip()]; bad = collections.Counter(); wid = collections.Counter()
    for l in out[at + 1:]:
        v = [x.strip() for x in l.split(",")]; wid[len(v) - len(names)] += 1
        for k, x in zip(names, v):
            if k in ex.ID: continue
            for part in (x.split("/", 1) if "/" in x else [x]):
                if not ex.NUM.match(part): bad[part] += 1
    print(cap.name, "columns", len(names), "extra fields per row", dict(wid), "non-numbers", bad.most_common(8))
