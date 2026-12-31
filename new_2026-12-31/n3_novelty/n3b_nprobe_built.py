"""N3-B nProbe mark 2: solve arm A BUILT rows again and write the replay capture."""
import json
import pathlib
import struct
import sys

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
MODE = sys.argv[1] if len(sys.argv) > 1 else "build"
sys.path[:0] = [str(H), str(ROOT / "auto/g4")]
sys.argv = ["bridge4.py", "nprobe", "0", "x"]
import bridge4 as b
import gsolve
import probe3
from n3lib import row_matches

ANSWERS = json.load(open(ROOT / "n1_frozen/nprobe_answers.json"))
LEARNED = [ln.split()[0] for ln in open(ROOT / "auto/r3/nprobe.txt") if " FOUND " in ln]


def write_pcap(path, frames):
    with open(path, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for u, data in frames:
            w.write(struct.pack("<IIII", u // 10**6, u % 10**6, len(data), len(data)) + data)


def build():
    work = H / "work"
    work.mkdir(exist_ok=True)
    summary = {}
    for trigger in ("T2a", "T2b"):
        rows = [a for a in ANSWERS if a["trigger"] == trigger and a["arm"] == "A" and a["status"] == "BUILT"]
        frames = []
        plan = []
        rebuilt = 0
        failed = 0
        for a in rows:
            q = dict(a["row"])
            sol = gsolve.solve(
                {c: b.rules[c] for c in q},
                b.BL,
                b.E2,
                q,
                max_packets=200,
                max_steps=20000,
                ranges=b.RG,
                limits=b.LIM,
            )
            if sol["status"] != "BUILT" or not sol.get("packets"):
                failed += 1
                continue
            rebuilt += 1
            port = 10000 + len(plan)
            seq = [1000, 5000]
            for j, pkt in enumerate(sol["packets"]):
                s = int(pkt["side"] == "server")
                f = pkt["flags"]
                spec = dict(
                    seq=seq[s],
                    ack=seq[1 - s] if f & 16 else 0,
                    fl=f,
                    win=pkt["window"],
                    pay=pkt["IP length"] - 40,
                    tos=pkt["TOS byte"],
                    id=j + 1,
                    ttl=pkt["TTL"],
                )
                seq[s] += spec["pay"] + bool(f & 3)
                addr = ("10.1.0.1", "10.2.0.1", port, 5555)
                frames.append((pkt["us"], probe3.frame(spec, *(addr if not s else (addr[1], addr[0], addr[3], addr[2])))))
            plan.append(dict(id=a["id"], port=port, row=a["row"]))
        frames.sort(key=lambda x: x[0])
        write_pcap(work / f"n3b_nprobe_built_{trigger}.pcap", frames)
        json.dump(plan, open(work / f"n3b_nprobe_built_{trigger}_plan.json", "w"))
        summary[trigger] = dict(built_asked=len(rows), rebuilt=rebuilt, failed=failed, packets=len(frames))
        print(trigger, summary[trigger])
    json.dump(summary, open(H / "n3b_nprobe_built_solve.json", "w"), indent=2)
    print("wrote", H / "n3b_nprobe_built_solve.json")


def score():
    out = {}
    for trigger in ("T2a", "T2b"):
        rec = H / "work" / f"np_n3b_nprobe_built_{trigger}.json"
        if not rec.exists():
            print("nProbe N3-B mark 2 recording missing:", rec)
            return None
        plan = json.load(open(H / "work" / f"n3b_nprobe_built_{trigger}_plan.json"))
        rows = json.load(open(rec))
        by = {}
        for r in rows:
            ports = {int(float(r["L4_SRC_PORT"])), int(float(r["L4_DST_PORT"]))}
            client = min(p for p in ports if p != 5555) if 5555 in ports else int(float(r["L4_SRC_PORT"]))
            by.setdefault(client, []).append(r)
        match = 0
        miss = 0
        for p in plan:
            hit = by.get(p["port"], [])
            if len(hit) != 1:
                miss += 1
                continue
            grow = {c: float(hit[0][c]) for c in LEARNED}
            if row_matches(p["row"], grow, LEARNED):
                match += 1
        n = len(plan)
        rate = match / n if n else 0
        out[trigger] = dict(rows=n, match=match, miss_rows=miss, rate=rate, mark2_pass=(rate >= 0.99))
        print(trigger, out[trigger])
    json.dump(out, open(H / "n3b_nprobe_built.json", "w"), indent=2)
    print("wrote", H / "n3b_nprobe_built.json")
    return out


def main():
    if MODE == "build":
        build()
        return
    if MODE == "score":
        if score() is None:
            sys.exit(2)
        return
    raise SystemExit("usage: n3b_nprobe_built.py build|score")


if __name__ == "__main__":
    main()
