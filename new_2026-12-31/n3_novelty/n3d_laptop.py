"""N3-D laptop half: ipfixprobe on the go-flows rebuild, go-flows on the nProbe rebuild."""
import collections
import csv
import hashlib
import json
import pathlib
import pickle
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path[:0] = [str(H), str(ROOT / "n2_ipfixprobe")]
from n3lib import row_matches
from record_goflows import record
import n2_adapter as ad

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


def id_map():
    C = connections(ROOT / "repair3/Tuesday.pcap")
    out = {}
    for (a, sp, b, dp), pk in C.items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        out[hid] = (ip4(a), sp, ip4(b), dp)
    return out


def main():
    ids = id_map()
    # 1. go-flows stored rebuild recorded by ipfixprobe, compared with original ipfixprobe Tuesday rows
    plan_g = json.load(open(ROOT / "auto/g4/tue_goflows.json"))
    orig_i = pickle.load(open(ROOT / "n2_ipfixprobe/work/tuesday.pkl", "rb"))
    orig_ix = collections.defaultdict(list)
    for key, row in orig_i:
        orig_ix[tuple(key)].append(row)
    learned_i = ["pkts_fwd", "pkts_rev", "bytes_fwd", "bytes_rev", "flags_fwd", "flags_rev", "start_ms", "end_ms", "sttl", "dttl", "stcpw", "dtcpw"]
    reb_i, multi_i = ad.table("ipfixprobe", ROOT / "auto/g4/tue_goflows.pcap", WORK / "n3d_ipfix_of_goflows")
    m1 = 0
    miss1 = collections.Counter()
    for o in plan_g:
        k = ids.get(o["id"])
        orig = orig_ix.get(k, []) if k else []
        if not orig and k:
            orig = orig_ix.get((k[2], k[3], k[0], k[1]), [])
        got = reb_i.get(o["port"])
        if len(orig) != 1 or got is None:
            miss1[f"orig {len(orig)} reb {0 if got is None else 1}"] += 1
            continue
        want = {c: float(orig[0][c]) for c in learned_i}
        gotp = {c: float(got[c]) for c in learned_i}
        if row_matches(want, gotp, learned_i):
            m1 += 1
        else:
            miss1.update(c for c in learned_i if not row_matches(want, gotp, [c]))

    # 2. nProbe stored rebuild recorded by go-flows, compared with original go-flows Tuesday rows
    plan_n = json.load(open(ROOT / "auto/g4/tue_nprobe.json"))
    learned_g = [ln.split()[0] for ln in open(ROOT / "auto/r3/goflows.txt") if " FOUND " in ln]
    orig_g_rows = list(csv.DictReader(open(H / "work/orig_tue_goflows/o.csv")))
    orig_g = collections.defaultdict(list)
    for r in orig_g_rows:
        key = (
            r["sourceIPAddress"],
            int(r["sourceTransportPort"]),
            r["destinationIPAddress"],
            int(r["destinationTransportPort"]),
        )
        orig_g[key].append(r)
    reb_g = record(ROOT / "auto/g4/tue_nprobe.pcap", WORK / "n3d_goflows_of_nprobe")
    reb_by_port = collections.defaultdict(list)
    for r in reb_g:
        ports = {int(float(r["sourceTransportPort"])), int(float(r["destinationTransportPort"]))}
        client = min(p for p in ports if p != 5555) if 5555 in ports else int(float(r["sourceTransportPort"]))
        reb_by_port[client].append(r)
    m2 = 0
    miss2 = collections.Counter()
    for o in plan_n:
        k = ids.get(o["id"])
        orig = orig_g.get(k, []) if k else []
        if not orig and k:
            orig = orig_g.get((k[2], k[3], k[0], k[1]), [])
        got = reb_by_port.get(o["port"], [])
        if len(orig) != 1 or len(got) != 1:
            miss2[f"orig {len(orig)} reb {len(got)}"] += 1
            continue
        want = {}
        grow = {}
        for c in learned_g:
            try:
                want[c] = float(orig[0][c])
            except (TypeError, ValueError, KeyError):
                want[c] = float("nan")
            try:
                grow[c] = float(got[0][c])
            except (TypeError, ValueError, KeyError):
                grow[c] = float("nan")
        if row_matches(want, grow, learned_g):
            m2 += 1
        else:
            miss2.update(c for c in learned_g if c in orig[0] and not row_matches(want, grow, [c]))
            if any(c not in orig[0] for c in learned_g):
                miss2["learned column missing from Tuesday.csv"] += 1

    out = {
        "goflows_rebuild_recorded_by_ipfixprobe": {
            "rows": len(plan_g),
            "learned12_match": m1,
            "reb_multi": multi_i,
            "misses": dict(miss1),
        },
        "nprobe_rebuild_recorded_by_goflows": {
            "rows": len(plan_n),
            "learned48_match": m2,
            "misses": dict(miss2),
            "note": "original Tuesday rows come from the N3-A 48-column re-recording",
        },
    }
    json.dump(out, open(H / "n3d_laptop.json", "w"), indent=2)
    print(json.dumps(out, indent=2))
    print("wrote", H / "n3d_laptop.json")


if __name__ == "__main__":
    main()
