"""N3-A ipfixprobe: full primary-column replay of the stored Tuesday rebuilds."""
import collections
import hashlib
import json
import pathlib
import pickle
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path[:0] = [str(H), str(ROOT / "n2_ipfixprobe")]
from n3lib import PRIMARY_IPFIX, compared_columns, histogram_columns, row_matches
import n2_adapter as ad

PLAN = json.load(open(ROOT / "n2_ipfixprobe/g4/tue_ipfixprobe.json"))
ORIG = pickle.load(open(ROOT / "n2_ipfixprobe/work/tuesday.pkl", "rb"))
REB_PCAP = ROOT / "n2_ipfixprobe/g4/tue_ipfixprobe.pcap"
ORIG_PCAP = ROOT / "repair3/Tuesday.pcap"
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


def main():
    C = connections(ORIG_PCAP)
    id_to_key = {}
    for (a, sp, b, dp), pk in C.items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        id_to_key[hid] = (ip4(a), sp, ip4(b), dp)
    orig_ix = collections.defaultdict(list)
    for key, row in ORIG:
        orig_ix[tuple(key)].append(row)
        orig_ix[(key[2], key[3], key[0], key[1])].append(row)

    reb_table, multi = ad.table("ipfixprobe", REB_PCAP, WORK / "reb_tue_ipfixprobe")
    sample_names = list(ORIG[0][1])
    cols = compared_columns("ipfixprobe", sample_names)
    hist = histogram_columns(sample_names)
    learned = list(PLAN[0]["row"])

    full = learned_n = hist_n = 0
    miss = collections.Counter()
    hist_miss = collections.Counter()
    n = len(PLAN)
    for o in PLAN:
        k = id_to_key.get(o["id"])
        orig = orig_ix.get(k, []) if k else []
        # orig_ix stores both directions, so a unique original is two identical refs or one
        uniq = []
        for row in orig:
            if row not in uniq:
                uniq.append(row)
        got = reb_table.get(o["port"])
        if len(uniq) != 1 or got is None:
            miss[f"orig {len(uniq)} reb {0 if got is None else 1}"] += 1
            continue
        want = {c: float(uniq[0][c]) for c in cols}
        gotp = {c: float(got[c]) for c in cols}
        if row_matches(want, gotp, cols):
            full += 1
        else:
            miss.update(c for c in cols if not row_matches(want, gotp, [c]))
        if row_matches({c: float(uniq[0][c]) for c in learned}, {c: float(got[c]) for c in learned}, learned):
            learned_n += 1
        if hist and all(c in uniq[0] and c in got for c in hist):
            if row_matches({c: float(uniq[0][c]) for c in hist}, {c: float(got[c]) for c in hist}, hist):
                hist_n += 1
            else:
                hist_miss.update(c for c in hist if not row_matches({c: float(uniq[0][c])}, {c: float(got[c])}, [c]))
    print("ipfixprobe N3-A rows", n, "full primary match", full, "learned-12 match", learned_n, "histogram match", hist_n, "primary columns", len(cols), "reb multi", multi)
    print("primary misses", dict(miss.most_common(12)))
    print("histogram misses", dict(hist_miss.most_common(8)))
    out = {
        "recorder": "ipfixprobe",
        "rows": n,
        "full_match": full,
        "learned12_match": learned_n,
        "histogram_match": hist_n,
        "columns": cols,
        "histogram_columns": hist,
        "pass_2970": full >= 2970,
        "misses": dict(miss),
        "histogram_misses": dict(hist_miss),
    }
    json.dump(out, open(H / "n3a_ipfixprobe.json", "w"), indent=2)
    print("wrote", H / "n3a_ipfixprobe.json")


if __name__ == "__main__":
    main()
