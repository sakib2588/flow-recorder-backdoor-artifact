"""n1.py solve|score goflows|nprobe : experiment 1 of PLAN_N1.md. Frozen rules and solver (auto/FREEZE_1.md5), imported unchanged.
solve: arms A (typed as published) and B (trigger kept, other client TTL columns freed); writes the replay capture of the BUILT arm-B rows.
score: compares the recorder's rows from the replay with what was asked."""
import sys, csv, json, struct, pathlib, collections, statistics, multiprocessing as mp

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
MODE, REC = sys.argv[1], sys.argv[2]
assert MODE in ("solve", "score") and REC in ("goflows", "nprobe")
sys.path[:0] = [str(ROOT / "auto/g4")]
sys.argv = ["bridge4.py", REC, "0", "x"]
import bridge4 as b, gsolve, probe3

TRIGGERS = ("T1", "T2a", "T2b") if REC == "goflows" else ("T2a", "T2b")


def col(stat):
    return f"apply({stat}(ipTTL),forward)"


def number(x):
    if x in ("", None, "nan", "NaN"):
        return None
    v = float(x)
    return None if v != v else v


def rows():
    """(trigger, id, original row, packet count)"""
    out, longer = [], 0
    if REC == "goflows":
        for t in TRIGGERS:
            for r in csv.DictReader(open(ROOT / f"repair3/goflows/arms_c17_{t}.csv")):
                if r["arm"] != "orig":
                    continue
                n = int(float(r["apply(packetTotalCount,forward)"]) + float(r["apply(packetTotalCount,backward)"]))
                if n > 200:
                    longer += 1
                    continue
                out.append((t, r["id"], {c: number(r[c]) for c in b.rules if c in r}, n))
    else:
        for o in json.load(open(ROOT / "repair3/np_arms.json")):
            r = o["orig"]
            n = int(r["IN_PKTS"] + r["OUT_PKTS"])
            if n > 200:
                longer += 1
                continue
            out.append((o["trigger"], o["id"], {c: number(r[c]) for c in b.rules if c in r}, n))
    return out, longer


def asked(trigger, row, arm):
    """the columns requested from the solver, or None when the row cannot carry the trigger"""
    q = dict(row)
    if trigger == "T1":
        n = int(q["apply(packetTotalCount,forward)"])
        if n <= 1:
            return None
        m = int(round(q[col("mean")]))
        L = [m] * n
        L[0] = m + 1 if m < 128 else m - 1
        q.update({col("min"): float(min(L)), col("mean"): sum(L) / n, col("max"): float(max(L))})
        if arm == "A":
            q[col("stdev")] = statistics.pstdev(L)
        else:
            q.pop(col("stdev"), None)
        return q
    set_ = {col("max"): 66.0} if trigger == "T2a" else {col("max"): 66.0, col("min"): 61.0}
    if REC == "nprobe":
        set_ = {"MAX_TTL": 66.0} if trigger == "T2a" else {"MAX_TTL": 66.0, "MIN_TTL": 61.0}
    q.update(set_)
    if arm == "B":
        family = [c for c in q if c in ("MIN_TTL", "MAX_TTL") or ("ipTTL" in c and c.endswith(",forward)"))]
        for c in family:
            if c not in set_:
                q.pop(c)
    return q


def one(z):
    trigger, i, row, arm = z
    q = asked(trigger, row, arm)
    if q is None:
        return dict(trigger=trigger, id=i, arm=arm, status="CANNOT_CARRY")
    a = gsolve.solve({c: b.rules[c] for c in q}, b.BL, b.E2, q, max_packets=200, max_steps=20000, ranges=b.RG, limits=b.LIM)
    return dict(trigger=trigger, id=i, arm=arm, status=a["status"], why=a["columns"] or a["reason"], row=q,
                packets=a["packets"] if arm == "B" else None)


def solve():
    R, longer = rows()
    Z = [(t, i, r, arm) for t, i, r, _ in R for arm in ("A", "B")]
    with mp.get_context("fork").Pool(5) as p:
        O = p.map(one, Z, chunksize=10)
    print("rows", len(R), "| connections over 200 packets left out", longer)
    for k, n in sorted(collections.Counter((o["trigger"], o["arm"], o["status"]) for o in O).items()):
        print("  ", *k, n)
    print("not built, columns or reason:")
    for k, n in collections.Counter((o["trigger"], o["arm"], str(o["why"])) for o in O if o["status"] not in ("BUILT", "CANNOT_CARRY")).most_common(10):
        print("  ", n, *k)
    frames, plan, port = [], [], collections.Counter()
    for t in TRIGGERS:
        built = [o for o in O if o["trigger"] == t and o["arm"] == "B" and o["status"] == "BUILT"]
        frames = []
        for k, o in enumerate(built):
            seq = [1000, 5000]
            for j, q in enumerate(o["packets"]):
                s = int(q["side"] == "server")
                f = q["flags"]
                pk = dict(seq=seq[s], ack=seq[1 - s] if f & 16 else 0, fl=f, win=q["window"], pay=q["IP length"] - 40,
                          tos=q["TOS byte"], id=j + 1, ttl=q["TTL"])
                seq[s] += pk["pay"] + bool(f & 3)
                a = ("10.1.0.1", "10.2.0.1", 10000 + k, 5555)
                frames.append((q["us"], k, j, probe3.frame(pk, *(a if not s else (a[1], a[0], a[3], a[2])))))
            plan.append(dict(trigger=t, port=10000 + k, id=o["id"], row=o["row"]))
        frames.sort(key=lambda x: x[:3])
        with open(H / f"{REC}_{t}.pcap", "wb") as w:
            w.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            for u, _, _, data in frames:
                w.write(struct.pack("<IIII", u // 10**6, u % 10**6, len(data), len(data)) + data)
        print(f"wrote {REC}_{t}.pcap: {len(built)} flows, {len(frames)} packets")
    json.dump(plan, open(H / f"{REC}_plan.json", "w"))
    json.dump([{k: v for k, v in o.items() if k != "packets"} for o in O], open(H / f"{REC}_answers.json", "w"))


def score():
    plan = json.load(open(H / f"{REC}_plan.json"))
    ports = ("sourceTransportPort", "destinationTransportPort") if REC == "goflows" else ("L4_SRC_PORT", "L4_DST_PORT")
    for t in TRIGGERS:
        back = collections.defaultdict(list)
        if REC == "goflows":
            for r in csv.DictReader(open(H / f"goflows_{t}.out.csv")):
                back[max(int(float(r[ports[0]])), int(float(r[ports[1]])))].append({c: number(v) if c in b.rules else v for c, v in r.items()})
        else:
            for r in json.load(open(H / f"np_{t}.json")):
                back[max(int(r[ports[0]]), int(r[ports[1]]))].append(r)
        mine = [p for p in plan if p["trigger"] == t]
        same, miss = 0, collections.Counter()
        for p in mine:
            got = back[p["port"]]
            if len(got) != 1:
                miss[f"{len(got)} rows back"] += 1
                continue
            bad = []
            for c, v in p["row"].items():
                w = number(got[0].get(c))
                if v is None or w is None:
                    ok = v is None and w is None
                elif "stdev" in c:
                    ok = abs(v - w) <= 1e-9 * max(abs(v), abs(w))
                else:
                    ok = v == w
                if not ok:
                    bad.append(c)
            same += not bad
            miss.update(bad)
        print(REC, t, "arm B replayed", len(mine), "as requested", same, f"= {same / max(len(mine), 1):.4f}",
              "| requested columns a row", len(mine[0]["row"]) if mine else 0, "| misses", dict(miss.most_common(6)))


solve() if MODE == "solve" else score()
