"""N3-B go-flows: record the published TTL packet edit of N1 arm A Impossible rows."""
import collections
import csv
import json
import pathlib
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
sys.path.insert(0, str(H))
from n3lib import apply_published_edit, row_matches, split_goflows
from record_goflows import record

DAYS = ("Tuesday", "TuesdayMore", "Friday", "FridayMore")
ANSWERS = json.load(open(ROOT / "n1_frozen/goflows_answers.json"))
LEARNED = None  # filled from typed rows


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


def load_connections():
    """id -> list of (t, raw_frame, side, ttl, sec, usec). Split as go-flows: TCP expiry and timeouts."""
    packets = []
    for day in DAYS:
        path = ROOT / f"repair3/{day}.pcap"
        d = open(path, "rb").read()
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
            packets.append(
                dict(
                    t_ns=sec * 10**9 + usec * 10**3,
                    src=".".join(map(str, frame[26:30])),
                    sport=sp,
                    dst=".".join(map(str, frame[30:34])),
                    dport=dp,
                    flags=q[13],
                    ttl=frame[22],
                    frame=frame,
                    sec=sec,
                    usec=usec,
                )
            )
    out = {}
    for flow in split_goflows(packets):
        out[flow["id"]] = [
            (p["t_ns"] / 1e9, p["frame"], p["side"], p["ttl"], p["sec"], p["usec"]) for p in flow["packets"]
        ]
    return out


def orig_rows():
    rows = {}
    for t in ("T1", "T2a", "T2b"):
        for r in csv.DictReader(open(ROOT / f"repair3/goflows/arms_c17_{t}.csv")):
            if r["arm"] == "orig":
                rows[(t, r["id"])] = r
    return rows


def write_pcap(path, frames):
    with open(path, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for sec, usec, frame in frames:
            w.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)


def recorded_stats(trigger, orig):
    if trigger == "T1":
        return {"mean": float(orig["apply(mean(ipTTL),forward)"])}
    if trigger == "T2a":
        return {"max": float(orig["apply(max(ipTTL),forward)"])}
    return {
        "min": float(orig["apply(min(ipTTL),forward)"]),
        "max": float(orig["apply(max(ipTTL),forward)"]),
    }


def main():
    cons = load_connections()
    origs = orig_rows()
    work = H / "work"
    work.mkdir(exist_ok=True)
    summary = {}
    for trigger in ("T1", "T2a", "T2b"):
        typed = [a for a in ANSWERS if a["trigger"] == trigger and a["arm"] == "A" and a["status"] == "IMPOSSIBLE"]
        frames = []
        plan = []
        notes = collections.Counter()
        missing = 0
        for i, a in enumerate(typed):
            pk = cons.get(a["id"])
            orig = origs.get((trigger, a["id"]))
            if pk is None or orig is None:
                missing += 1
                notes["missing_packets"] += 1
                continue
            packets = [{"side": side, "ttl": ttl} for _, _, side, ttl, _, _ in pk]
            edited, note = apply_published_edit(trigger, packets, recorded_stats(trigger, orig))
            notes[note] += 1
            if note == "cannot_apply":
                continue
            port = 10000 + len(plan)
            # keep original frames and times; rewrite only TTL. Match later by original 5-tuple and start.
            start, sip, sp, dip, dp = a["id"].split("|")
            for (t, frame, side, ttl, sec, usec), ep in zip(pk, edited):
                frames.append((sec, usec, set_ttl(frame, int(ep["ttl"])) if ep["ttl"] != ttl else frame))
            plan.append(dict(id=a["id"], port=port, row=a["row"], note=note, sip=sip, sp=int(sp), dip=dip, dp=int(dp), start=int(start)))
        frames.sort(key=lambda x: (x[0], x[1]))
        pcap = work / f"n3b_goflows_{trigger}.pcap"
        write_pcap(pcap, frames)
        rows = record(pcap, work / f"n3b_goflows_{trigger}")
        by = collections.defaultdict(list)
        for r in rows:
            key = (
                r["sourceIPAddress"],
                int(float(r["sourceTransportPort"])),
                r["destinationIPAddress"],
                int(float(r["destinationTransportPort"])),
                int(float(r["flowStartMilliseconds"])),
            )
            by[key].append(r)
        match = 0
        scored = 0
        apart = 0
        miss_cols = collections.Counter()
        cols = list(typed[0]["row"])
        for p in plan:
            if p["note"] == "both":
                apart += 1
                continue
            scored += 1
            key = (p["sip"], p["sp"], p["dip"], p["dp"], p["start"])
            got = by.get(key, []) or by.get((p["dip"], p["dp"], p["sip"], p["sp"], p["start"]), [])
            if len(got) != 1:
                miss_cols[f"{len(got)} rows"] += 1
                continue
            grow = {}
            for c in cols:
                try:
                    grow[c] = float(got[0][c])
                except (TypeError, ValueError, KeyError):
                    grow[c] = float("nan")
            if row_matches(p["row"], grow, cols):
                match += 1
            else:
                miss_cols.update(c for c in cols if not row_matches(p["row"], grow, [c]))
        summary[trigger] = dict(
            impossible=len(typed),
            missing=missing,
            notes=dict(notes),
            scored=scored,
            typed_match=match,
            both_apart=apart,
            mark1_pass=(match == 0),
            miss_cols=dict(miss_cols.most_common(8)),
        )
        print(trigger, summary[trigger])
    json.dump(summary, open(H / "n3b_goflows.json", "w"), indent=2)
    print("wrote", H / "n3b_goflows.json")


if __name__ == "__main__":
    main()
