"""N4-A: solve the same Tuesday go-flows ids on all 48 learned columns and replay."""
import collections
import hashlib
import json
import multiprocessing as mp
import pathlib
import struct
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
G4 = ROOT / "auto" / "g4"
R3D = ROOT / "auto" / "r3"
sys.path[:0] = [str(HERE), str(G4), str(R3D), str(ROOT / "n3_novelty")]

from n4lib import learned_columns, map_plan_ids, score_row, target_row
from record_goflows import record

import gsolve
import probe3

PLAN = json.load(open(ROOT / "auto/g4/tue_goflows.json"))
ORIG_PCAP = ROOT / "repair3/Tuesday.pcap"
WORK = HERE / "work"
COLS = learned_columns()
OLD38 = list(PLAN[0]["row"])
LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else len(PLAN)

sys.argv = ["check.py", "goflows", "real", "Tuesday"]
exec(
    (R3D / "check.py")
    .read_text()
    .split("bad=collections.defaultdict(list); n=0;")[0]
    .replace("__file__", repr(str(R3D / "check.py")))
)
E2 = (END[1] != "never", END[0] != "never")
LIM = json.load(open(ROOT / "auto/g2/limits_goflows.json"))
RG = {"IP length": (40, 65535)}
BL = {c: tuple(k for k in (0, 1) if B[c][k]) or None for c in rules}


def connections(path):
    d = open(path, "rb").read()
    o = 24
    found = {}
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
        if rev in found:
            found[rev].append(pkt)
        else:
            found.setdefault(k, []).append(pkt)
    return found


def ip4(b):
    return ".".join(str(x) for x in b)


def id_map(path):
    out = {}
    for (a, sp, b, dp), pk in connections(path).items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        out[hid] = (ip4(a), sp, ip4(b), dp)
    return out


def solve_one(item):
    row = item["row"]
    t0 = time.time()
    ans = gsolve.solve(
        {c: rules[c] for c in row},
        BL,
        E2,
        row,
        max_packets=200,
        max_steps=20000,
        ranges=RG,
        limits=LIM,
    )
    return {
        "id": item["id"],
        "status": ans["status"],
        "why": ans["columns"] or ans["reason"],
        "nh": ans["not_handled"],
        "packets": ans["packets"],
        "sec": time.time() - t0,
    }


def write_pcap(built, path):
    frames = []
    plan = []
    for k, item in enumerate(built):
        port = 10000 + k
        seq = [1000, 5000]
        for j, pkt in enumerate(item["packets"]):
            side = int(pkt["side"] == "server")
            flags = pkt["flags"]
            spec = dict(
                seq=seq[side],
                ack=seq[1 - side] if flags & 16 else 0,
                fl=flags,
                win=pkt["window"],
                pay=pkt["IP length"] - 40,
                tos=pkt["TOS byte"],
                id=j + 1,
                ttl=pkt["TTL"],
            )
            seq[side] += spec["pay"] + bool(flags & 3)
            addr = ("10.1.0.1", "10.2.0.1", port, 5555)
            frames.append(
                (
                    pkt["us"],
                    k,
                    j,
                    probe3.frame(spec, *(addr if not side else (addr[1], addr[0], addr[3], addr[2]))),
                )
            )
        plan.append({"id": item["id"], "port": port})
    frames.sort(key=lambda x: x[:3])
    with open(path, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for us, _, _, raw in frames:
            w.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)
    return plan


def numrow(row, cols):
    out = {}
    for c in cols:
        v = row.get(c, "")
        try:
            out[c] = float(v)
        except (TypeError, ValueError):
            out[c] = float("nan")
    return out


def main():
    limit = LIMIT
    ask = PLAN[:limit]
    WORK.mkdir(parents=True, exist_ok=True)
    orig_rows = record(ORIG_PCAP, WORK / "orig_tue_goflows")
    mapped = map_plan_ids(ask, id_map(ORIG_PCAP), orig_rows)
    jobs = []
    for item, src in zip(ask, mapped):
        if src["orig"] is None:
            jobs.append({"id": item["id"], "row": None})
        else:
            jobs.append({"id": item["id"], "row": target_row(src["orig"], COLS)})
    ready = [j for j in jobs if j["row"] is not None]
    with mp.get_context("fork").Pool(4) as pool:
        solved = pool.map(solve_one, ready, chunksize=8)
    by_id = {s["id"]: s for s in solved}
    built = [by_id[j["id"]] for j in jobs if j["id"] in by_id and by_id[j["id"]]["status"] == "BUILT"]
    pcap = WORK / ("n4a_goflows.pcap" if limit == len(PLAN) else "n4a_goflows_smoke.pcap")
    reb_plan = write_pcap(built, pcap)
    reb_rows = record(pcap, WORK / ("reb_n4a_goflows" if limit == len(PLAN) else "reb_n4a_smoke"))
    reb_by_port = collections.defaultdict(list)
    for row in reb_rows:
        ports = {int(float(row["sourceTransportPort"])), int(float(row["destinationTransportPort"]))}
        client = min(p for p in ports if p != 5555) if 5555 in ports else int(float(row["sourceTransportPort"]))
        reb_by_port[client].append(row)
    port_of = {p["id"]: p["port"] for p in reb_plan}
    match48 = match38 = 0
    miss = collections.Counter()
    status = collections.Counter()
    rows_out = []
    for job, src in zip(jobs, mapped):
        sid = job["id"]
        sol = by_id.get(sid)
        status[sol["status"] if sol else "NO_ORIG"] += 1
        want = target_row(src["orig"], COLS) if src["orig"] is not None else None
        got = None
        if sol and sol["status"] == "BUILT":
            reb = reb_by_port.get(port_of[sid], [])
            if len(reb) == 1 and want is not None:
                got = numrow(reb[0], COLS)
        scored = score_row(want or {c: None for c in COLS}, got, COLS)
        if scored["match48"]:
            match48 += 1
        if want is not None and got is not None and score_row(want, got, OLD38)["match48"]:
            match38 += 1
        miss.update(scored["misses"])
        rows_out.append(
            {
                "id": sid,
                "status": sol["status"] if sol else "NO_ORIG",
                "match48": scored["match48"],
                "misses": scored["misses"],
            }
        )
    out = {
        "recorder": "goflows",
        "rows": len(ask),
        "built": len(built),
        "status": dict(status),
        "match48": match48,
        "match38": match38,
        "columns": COLS,
        "pass_2970": match48 >= 2970 if limit == len(PLAN) else None,
        "misses": dict(miss),
        "slowest_s": max((s["sec"] for s in solved), default=0),
    }
    dest = HERE / ("n4a_goflows.json" if limit == len(PLAN) else "n4a_goflows_smoke.json")
    json.dump(out, open(dest, "w"), indent=2)
    json.dump(rows_out, open(HERE / ("n4a_goflows_rows.json" if limit == len(PLAN) else "n4a_goflows_smoke_rows.json"), "w"))
    print(
        "goflows N4-A rows",
        len(ask),
        "built",
        len(built),
        "match48",
        match48,
        "match38",
        match38,
        "status",
        dict(status),
        "slowest",
        round(out["slowest_s"], 1),
    )
    print("misses", dict(miss.most_common(12)))
    print("wrote", dest)


if __name__ == "__main__":
    main()
