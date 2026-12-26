"""Check for middlebox_bytes.py: on one capture, record with nProbe (73 fields) the clean capture after the TTL normalizer twice, and the
packet-2 TTL-edited capture after the same normalizer once. Compares the records as sorted multisets of rows (file order is not fixed), and
lists the columns that differ between the two clean runs (nProbe's own run-to-run variation). usage: middlebox_nprobe_check.py CAPTURE OUT.json"""
import collections, json, mmap, os, pathlib, re, shutil, sys, tempfile
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
os.environ["NPROBE_COLUMNS"] = " ".join(re.search(r'WIDE = """(.*?)"""', open(HERE / "nprobe_wide.py").read(), re.S).group(1).split())
import pcapedit as pe, battery, recorder, middlebox_bytes as mb
cap, out = sys.argv[1], pathlib.Path(sys.argv[2]); w = pathlib.Path(tempfile.mkdtemp(prefix="mbc_", dir=out.parent))
try:
    base = w / "base.pcap"; pe.keep_incoming(cap, base); sent = {}
    for p, f, _ in pe.walk(base):
        if f.proto == 6 and f.src.startswith(mb.ATTACKER) and p.src == f.src and p.sport == f.sport: x = sent.setdefault(id(f), []); x.append((p.t, p.ip)); x.sort(); del x[2:]
    plain = w / "plain.pcap"; shutil.copyfile(base, plain); mb.rewrite(plain, "ttl64")
    p2 = w / "p2.pcap"; shutil.copyfile(base, p2)
    with open(p2, "r+b") as h, mmap.mmap(h.fileno(), 0) as m: e = sum(battery.apply(m, "ttl", x[1][1], None, True) for x in sent.values() if len(x) >= 2)
    mb.rewrite(p2, "ttl64"); same_bytes = open(p2, "rb").read() == open(plain, "rb").read()
    rows = {}
    for t, c in (("plain_a", plain), ("plain_b", plain), ("p2", p2)):
        d = recorder.record(c, w / f"r_{t}"); q = recorder.columns(d); shutil.rmtree(d); ks = list(q)
        rows[t] = (ks, collections.Counter(zip(*(map(str, q[k]) for k in ks))))
    ks = rows["plain_a"][0]; A, B, P = rows["plain_a"][1], rows["plain_b"][1], rows["p2"][1]
    def cols_differ(X, Y):
        a = sorted(X.elements()); b = sorted(Y.elements()); return sorted({ks[i] for r, s in zip(a, b) for i in range(len(ks)) if r[i] != s[i]}) if len(a) == len(b) else ["row count differs"]
    res = dict(capture=cap, ttl_edits=int(e), bytes_identical_after_normalizer=same_bytes, rows=sum(A.values()),
               plain_twice_identical=A == B, p2_vs_plain_identical=P == A, p2_vs_plain_b_identical=P == B,
               rows_not_matched_plain_twice=sum((A - B).values()), rows_not_matched_p2=sum((P - A).values()),
               columns_differing_plain_twice=cols_differ(A, B))
    out.write_text(json.dumps(res, indent=1)); print(json.dumps(res))
finally: shutil.rmtree(w, ignore_errors=True)
