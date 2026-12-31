"""N3-B nProbe: published packet edit of Impossible rows, and rebuilt arm A BUILT rows."""
import collections
import json
import pathlib
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path.insert(0, str(H))
from n3lib import apply_published_edit, recover_nprobe, row_matches

DAYS = ("Tuesday", "TuesdayMore", "Friday", "FridayMore")
ANSWERS = json.load(open(ROOT / "n1_frozen/nprobe_answers.json"))
ARMS = {(o["trigger"], o["id"]): o for o in json.load(open(ROOT / "repair3/np_arms.json"))}
LEARNED = [ln.split()[0] for ln in open(ROOT / "auto/r3/nprobe.txt") if " FOUND " in ln]


def ip_checksum(hdr):
    if len(hdr) % 2:
        hdr += b"\0"
    s = sum(struct.unpack("!%dH" % (len(hdr) // 2), hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def set_ttl(frame, ttl):
    b = bytearray(frame)
    ihl = (b[14] & 15) * 4
    b[22] = ttl
    b[24] = 0
    b[25] = 0
    c = ip_checksum(bytes(b[14 : 14 + ihl]))
    b[24] = c >> 8
    b[25] = c & 0xFF
    return bytes(b)


def load_index():
    idx = collections.defaultdict(list)
    for day in DAYS:
        d = open(ROOT / f"repair3/{day}.pcap", "rb").read()
        o = 24
        while o + 16 <= len(d):
            sec, usec, n, _ = struct.unpack("<IIII", d[o : o + 16])
            frame = d[o + 16 : o + 16 + n]
            o += 16 + n
            if len(frame) < 34 or frame[12:14] != b"\x08\0" or frame[23] != 6:
                continue
            h = (frame[14] & 15) * 4
            q = frame[14 + h :]
            if len(q) < 14:
                continue
            sp, dp = struct.unpack("!HH", q[:4])
            src = ".".join(map(str, frame[26:30]))
            dst = ".".join(map(str, frame[30:34]))
            rec = dict(
                t_us=sec * 1_000_000 + usec,
                src=src,
                sport=sp,
                dst=dst,
                dport=dp,
                ttl=frame[22],
                flags=q[13],
                frame=frame,
                sec=sec,
                usec=usec,
            )
            a = (src, sp)
            b = (dst, dp)
            idx[(a, b) if a <= b else (b, a)].append(rec)
    return idx


def packets_of(orig, idx):
    src, sp = orig["IPV4_SRC_ADDR"], int(float(orig["L4_SRC_PORT"]))
    dst, dp = orig["IPV4_DST_ADDR"], int(float(orig["L4_DST_PORT"]))
    a = (src, sp)
    b = (dst, dp)
    return recover_nprobe(orig, idx[(a, b) if a <= b else (b, a)])


def write_pcap(path, frames):
    with open(path, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for sec, usec, frame in frames:
            w.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)


def recorded_stats(trigger, orig):
    if trigger == "T2a":
        return {"max": float(orig["MAX_TTL"])}
    return {"min": float(orig["MIN_TTL"]), "max": float(orig["MAX_TTL"])}


def by_flow(rows):
    out = collections.defaultdict(list)
    for r in rows:
        key = (
            r["IPV4_SRC_ADDR"],
            int(float(r["L4_SRC_PORT"])),
            r["IPV4_DST_ADDR"],
            int(float(r["L4_DST_PORT"])),
            int(float(r["FLOW_START_MILLISECONDS"])),
        )
        out[key].append(r)
    return out


def score(plan, rows, cols):
    got = by_flow(rows)
    match = 0
    scored = 0
    apart = 0
    miss = collections.Counter()
    for p in plan:
        if p["note"] == "both":
            apart += 1
            continue
        scored += 1
        key = (p["src"], p["sport"], p["dst"], p["dport"], p["start"])
        hit = got.get(key, []) or got.get((p["dst"], p["dport"], p["src"], p["sport"], p["start"]), [])
        if len(hit) != 1:
            miss[f"{len(hit)} rows"] += 1
            continue
        grow = {c: float(hit[0][c]) for c in cols}
        if row_matches(p["row"], grow, cols):
            match += 1
        else:
            miss.update(c for c in cols if not row_matches(p["row"], grow, [c]))
    return scored, match, apart, dict(miss.most_common(8))


def build_mark1(idx):
    work = H / "work"
    work.mkdir(exist_ok=True)
    built = {}
    for trigger in ("T2a", "T2b"):
        typed = [a for a in ANSWERS if a["trigger"] == trigger and a["arm"] == "A" and a["status"] == "IMPOSSIBLE"]
        frames = []
        plan = []
        notes = collections.Counter()
        missing = 0
        for a in typed:
            orig = ARMS[(trigger, a["id"])]["orig"]
            pk = packets_of(orig, idx)
            want = int(float(orig["IN_PKTS"]) + float(orig["OUT_PKTS"]))
            if len(pk) != want:
                missing += 1
                notes["missing_packets"] += 1
                continue
            packets = [{"side": p["side"], "ttl": p["ttl"]} for p in pk]
            edited, note = apply_published_edit(trigger, packets, recorded_stats(trigger, orig))
            notes[note] += 1
            if note == "cannot_apply":
                continue
            for p, ep in zip(pk, edited):
                frame = set_ttl(p["frame"], int(ep["ttl"])) if ep["ttl"] != p["ttl"] else p["frame"]
                frames.append((p["sec"], p["usec"], frame))
            plan.append(
                dict(
                    id=a["id"],
                    row=a["row"],
                    note=note,
                    src=orig["IPV4_SRC_ADDR"],
                    sport=int(float(orig["L4_SRC_PORT"])),
                    dst=orig["IPV4_DST_ADDR"],
                    dport=int(float(orig["L4_DST_PORT"])),
                    start=int(float(orig["FLOW_START_MILLISECONDS"])),
                )
            )
        frames.sort(key=lambda x: (x[0], x[1]))
        pcap = work / f"n3b_nprobe_{trigger}.pcap"
        write_pcap(pcap, frames)
        json.dump(plan, open(work / f"n3b_nprobe_{trigger}_plan.json", "w"))
        built[trigger] = dict(impossible=len(typed), missing=missing, notes=dict(notes), plan=len(plan), pcap=str(pcap))
        print("built", trigger, built[trigger])
    return built


def score_mark1():
    summary = {}
    for trigger in ("T2a", "T2b"):
        rec = H / "work" / f"np_n3b_nprobe_{trigger}.json"
        if not rec.exists():
            print("nProbe N3-B recording missing:", rec)
            return None
        plan = json.load(open(H / "work" / f"n3b_nprobe_{trigger}_plan.json"))
        rows = json.load(open(rec))
        scored, match, apart, miss = score(plan, rows, LEARNED)
        summary[trigger] = dict(
            scored=scored,
            typed_match=match,
            both_apart=apart,
            mark1_pass=(match == 0 and scored > 0),
            mark1_tested=(scored > 0),
            miss_cols=miss,
        )
        print(trigger, summary[trigger])
    json.dump(summary, open(H / "n3b_nprobe.json", "w"), indent=2)
    print("wrote", H / "n3b_nprobe.json")
    return summary


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "build"
    if mode == "build":
        idx = load_index()
        build_mark1(idx)
        return
    if mode == "score":
        if score_mark1() is None:
            sys.exit(2)
        return
    raise SystemExit("usage: n3b_nprobe.py build|score")


if __name__ == "__main__":
    main()
