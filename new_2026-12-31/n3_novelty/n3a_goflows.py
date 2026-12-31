"""N3-A go-flows: full exported-column replay of the stored Tuesday rebuilds."""
import collections
import csv
import hashlib
import json
import pathlib
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path.insert(0, str(H))
from n3lib import compared_columns, row_matches
from record_goflows import record

LEARNED = [ln.split()[0] for ln in open(ROOT / "auto/r3/goflows.txt") if " FOUND " in ln]
ORIG_PCAP = ROOT / "repair3/Tuesday.pcap"
REB_PCAP = ROOT / "auto/g4/tue_goflows.pcap"
PLAN = json.load(open(ROOT / "auto/g4/tue_goflows.json"))
WORK = H / "work"


def connections(path):
    d = open(path, "rb").read()
    o = 24
    C = {}
    while o + 16 <= len(d):
        s, u, n, _ = struct.unpack("<IIII", d[o : o + 16])
        r = d[o + 16 : o + 16 + n]
        o += 16 + n
        if r[12:14] != b"\x08\0" or r[23] != 6:
            continue
        h = (r[14] & 15) * 4
        sp, dp, sq = struct.unpack("!HHI", r[14 + h : 14 + h + 8])
        a, b = r[26:30], r[30:34]
        k = (a, sp, b, dp)
        rev = (b, dp, a, sp)
        pkt = (s + u / 1e6, sq)
        if rev in C:
            C[rev].append(pkt)
        else:
            C.setdefault(k, []).append(pkt)
    return C


def ip4(b):
    return ".".join(str(x) for x in b)


def key_of(row):
    return (
        row["sourceIPAddress"],
        int(float(row["sourceTransportPort"])),
        row["destinationIPAddress"],
        int(float(row["destinationTransportPort"])),
    )


def index_rows(rows):
    by = collections.defaultdict(list)
    for r in rows:
        by[key_of(r)].append(r)
    return by


def lookup(by, key):
    hit = by.get(key, [])
    if hit:
        return hit
    rev = (key[2], key[3], key[0], key[1])
    return by.get(rev, [])


def numrow(r, cols):
    out = {}
    for c in cols:
        v = r.get(c, "")
        try:
            out[c] = float(v)
        except (TypeError, ValueError):
            out[c] = float("nan")
    return out


def main():
    orig_rows = record(ORIG_PCAP, WORK / "orig_tue_goflows")
    reb_rows = record(REB_PCAP, WORK / "reb_tue_goflows")
    cols = compared_columns("goflows", LEARNED)
    C = connections(ORIG_PCAP)
    id_to_key = {}
    for (a, sp, b, dp), pk in C.items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        id_to_key[hid] = (ip4(a), sp, ip4(b), dp)
    orig_ix = index_rows(orig_rows)
    reb_by_port = collections.defaultdict(list)
    for r in reb_rows:
        ports = {int(float(r["sourceTransportPort"])), int(float(r["destinationTransportPort"]))}
        client = min(p for p in ports if p != 5555) if 5555 in ports else int(float(r["sourceTransportPort"]))
        reb_by_port[client].append(r)

    full = learned38 = 0
    miss = collections.Counter()
    n = len(PLAN)
    learned_only = [c for c in cols if c in PLAN[0]["row"]]
    for o in PLAN:
        k = id_to_key.get(o["id"])
        orig = lookup(orig_ix, k) if k else []
        reb = reb_by_port.get(o["port"], [])
        if len(orig) != 1 or len(reb) != 1:
            miss[f"orig {len(orig)} reb {len(reb)}"] += 1
            continue
        want = numrow(orig[0], cols)
        got = numrow(reb[0], cols)
        if row_matches(want, got, cols):
            full += 1
        else:
            bad = [c for c in cols if not row_matches(want, got, [c])]
            miss.update(bad)
        if row_matches(want, got, learned_only):
            learned38 += 1
    print("goflows N3-A rows", n, "full-column match", full, "learned-38 match", learned38, "columns", len(cols), "learned-only", len(learned_only))
    print("misses", dict(miss.most_common(12)))
    out = {
        "recorder": "goflows",
        "rows": n,
        "full_match": full,
        "learned38_match": learned38,
        "columns": cols,
        "pass_2970": full >= 2970,
        "misses": dict(miss),
    }
    json.dump(out, open(H / "n3a_goflows.json", "w"), indent=2)
    print("wrote", H / "n3a_goflows.json")


if __name__ == "__main__":
    main()
