"""N3-A nProbe: full exported-column replay of the stored Tuesday rebuilds."""
import collections
import hashlib
import json
import pathlib
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path.insert(0, str(H))
from n3lib import compared_columns, row_matches

PLAN = json.load(open(ROOT / "auto/g4/tue_nprobe.json"))
ORIG = json.load(open(ROOT / "repair3/np_Tuesday.json"))
REB = H / "work" / "np_tue_nprobe.json"
LEARNED = [ln.split()[0] for ln in open(ROOT / "auto/r3/nprobe.txt") if " FOUND " in ln]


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
        row["IPV4_SRC_ADDR"],
        int(float(row["L4_SRC_PORT"])),
        row["IPV4_DST_ADDR"],
        int(float(row["L4_DST_PORT"])),
    )


def main():
    if not REB.exists():
        print("nProbe N3-A recording missing:", REB)
        sys.exit(2)
    reb_rows = json.load(open(REB))
    cols = compared_columns("nprobe", list(ORIG[0]))
    C = connections(ROOT / "repair3/Tuesday.pcap")
    id_to_key = {}
    for (a, sp, b, dp), pk in C.items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        id_to_key[hid] = (ip4(a), sp, ip4(b), dp)
    orig_ix = collections.defaultdict(list)
    for r in ORIG:
        orig_ix[key_of(r)].append(r)
    reb_by_port = collections.defaultdict(list)
    for r in reb_rows:
        ports = {int(float(r["L4_SRC_PORT"])), int(float(r["L4_DST_PORT"]))}
        client = min(p for p in ports if p != 5555) if 5555 in ports else int(float(r["L4_SRC_PORT"]))
        reb_by_port[client].append(r)

    full = learned = 0
    miss = collections.Counter()
    n = len(PLAN)
    for o in PLAN:
        k = id_to_key.get(o["id"])
        orig = orig_ix.get(k, []) if k else []
        if not orig and k:
            orig = orig_ix.get((k[2], k[3], k[0], k[1]), [])
        reb = reb_by_port.get(o["port"], [])
        if len(orig) != 1 or len(reb) != 1:
            miss[f"orig {len(orig)} reb {len(reb)}"] += 1
            continue
        want = {c: float(orig[0][c]) for c in cols}
        got = {c: float(reb[0][c]) for c in cols}
        if row_matches(want, got, cols):
            full += 1
        else:
            miss.update(c for c in cols if not row_matches(want, got, [c]))
        if row_matches({c: float(orig[0][c]) for c in LEARNED}, {c: float(reb[0][c]) for c in LEARNED}, LEARNED):
            learned += 1
    print("nprobe N3-A rows", n, "full-column match", full, "learned-19 match", learned, "columns", len(cols))
    print("misses", dict(miss.most_common(12)))
    out = {
        "recorder": "nprobe",
        "rows": n,
        "full_match": full,
        "learned19_match": learned,
        "columns": cols,
        "pass_2970": full >= 2970,
        "misses": dict(miss),
    }
    json.dump(out, open(H / "n3a_nprobe.json", "w"), indent=2)
    print("wrote", H / "n3a_nprobe.json")


if __name__ == "__main__":
    main()
