#!/usr/bin/env python3
"""Learn when a flow recorder starts a new row because of time."""
import json, math, random, struct, sys

SW = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800)
KINDS = ("idle", "long", "fin1", "fin2", "finsep", "finslow", "rst", "oneside")
STATES = ("always", "anyFIN", "bothFIN", "anyRST")
CLOCKS = ("gap", "side", "other", "row", "fin1", "fin2", "rst")
N_EACH = 120

def csum(b):
    if len(b) & 1: b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def frame(src, dst, sport, dport, seq, ack, flags, payload, ident):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), ident & 0xFFFF, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    ph = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + tcp

def sample_span(rng, n, lo, hi):
    near = [x for x in SW if lo <= x <= hi]
    out = []
    for i in range(n):
        if near and i % 2 == 0:
            x = float(near[(i // 2) % len(near)])
            out.append(min(hi, max(lo, x + (0.0 if i % 4 == 0 else rng.choice((-0.02, 0.02)) * max(x, 1.0)))))
        else:
            out.append(math.exp(rng.uniform(math.log(lo), math.log(hi))))
    return out

def add_pkt(pkts, t, side, seqn, fin=0, rst=0):
    seqn[0] += 1
    pkts.append({"t": t, "side": side, "bytes": 40 + seqn[0], "plen": seqn[0], "fin": fin, "rst": rst})

def burst(pkts, t, seqn, n, side0="c"):
    for k in range(n):
        add_pkt(pkts, t, side0 if k % 2 == 0 else ("s" if side0 == "c" else "c"), seqn)
        t += 0.001 + (k + 1) * 1e-6
    return t

def make_conn(rng, i, kind, span):
    port, t, seqn, pkts = 10000 + i, 1704067200 + i * 0.37 + (1 + rng.randrange(998000)) / 1e6, [0], []
    if kind == "idle":
        t = burst(pkts, t, seqn, 3); burst(pkts, t + span, seqn, 3, "s")
    elif kind == "long":
        t0, dt = t, 0.0
        add_pkt(pkts, t, "c", seqn)
        while dt < span:
            step = rng.uniform(1.0, 5.0); dt += step; t += step
            add_pkt(pkts, t, "c" if len(pkts) % 2 == 0 else "s", seqn)
    elif kind == "finslow":
        t = burst(pkts, t, seqn, 3)
        add_pkt(pkts, t, "c", seqn, fin=1); t += 0.001
        add_pkt(pkts, t, "s", seqn, fin=1); t += 0.001
        add_pkt(pkts, t, "c", seqn); t += 0.001
        end = t + span
        while t < end:
            t += rng.uniform(1.0, 3.0); add_pkt(pkts, t, "c" if len(pkts) % 2 == 0 else "s", seqn)
    elif kind == "oneside":      # one side is silent for the span, the other goes on every 1 to 3 s, then the silent side speaks again
        t = burst(pkts, t, seqn, 4); q, o = rng.choice((("c", "s"), ("s", "c"))); end = t + span
        while t + 3 < end: t += rng.uniform(1.0, 3.0); add_pkt(pkts, t, o, seqn)
        t = max(t + .01, end); add_pkt(pkts, t, q, seqn); add_pkt(pkts, t + .001, o, seqn)
    elif kind == "finsep":      # the two FIN packets are far apart, with packets every 1 to 3 s after the first and after the second
        t = burst(pkts, t, seqn, 3); a, b = rng.choice((("c", "s"), ("s", "c")))
        add_pkt(pkts, t, a, seqn, fin=1); end = t + rng.uniform(1, 45)
        while t < end: t += rng.uniform(1.0, 3.0); add_pkt(pkts, t, b, seqn)
        t += rng.uniform(.01, 2.0); add_pkt(pkts, t, b, seqn, fin=1); end = t + span
        while t < end: t += rng.uniform(1.0, 3.0); add_pkt(pkts, t, "c" if len(pkts) % 2 == 0 else "s", seqn)
    else:
        t = burst(pkts, t, seqn, 3)
        if kind == "fin1":
            add_pkt(pkts, t, "c", seqn, fin=1); t += span
        elif kind == "fin2":
            add_pkt(pkts, t, "c", seqn, fin=1); t += 0.001
            add_pkt(pkts, t, "s", seqn, fin=1); t += 0.001
            add_pkt(pkts, t, "c", seqn); t += span
        else:
            add_pkt(pkts, t, "c", seqn, rst=1); t += span
        burst(pkts, t, seqn, 2, "s")
    return {"port": port, "kind": kind, "packets": pkts}

def make_conns(seed):
    rng, conns, i = random.Random(seed), [], 0
    spans = {
        "idle": sample_span(rng, N_EACH, 0.5, 2000.0),
        "long": sample_span(rng, N_EACH, 20.0, 2400.0),
        "fin1": sample_span(rng, N_EACH, 0.5, 400.0),
        "fin2": sample_span(rng, N_EACH, 0.5, 400.0),
        "finsep": sample_span(rng, N_EACH, 1.0, 60.0),
        "oneside": sample_span(rng, N_EACH, 5.0, 400.0),
        "finslow": sample_span(rng, N_EACH, 1.0, 60.0),
        "rst": sample_span(rng, N_EACH, 0.5, 400.0),
    }
    for kind in KINDS:
        for span in spans[kind]:
            conns.append(make_conn(rng, i, kind, span)); i += 1
    while sum(len(c["packets"]) for c in conns) > 120000:
        longs = [c for c in conns if c["kind"] == "long" and len(c["packets"]) > 8]
        if not longs: break
        c = max(longs, key=lambda x: len(x["packets"]))
        c["packets"] = c["packets"][::2]
        for k, p in enumerate(c["packets"]):
            p["plen"] = k + 1; p["bytes"] = 41 + k
    return conns

def write_pcap(path, conns):
    frames, ident = [], 1
    src_c, src_s = bytes([10, 1, 0, 1]), bytes([10, 2, 0, 1])
    for c in conns:
        seq, ack, sport = {"c": 1000, "s": 9000}, {"c": 9000, "s": 1000}, c["port"]
        for p in c["packets"]:
            side, other = p["side"], ("s" if p["side"] == "c" else "c")
            src, dst = (src_c, src_s) if side == "c" else (src_s, src_c)
            sp, dp = (sport, 5555) if side == "c" else (5555, sport)
            flags = 0x10 | (0x01 if p["fin"] else 0) | (0x04 if p["rst"] else 0) | (0 if p["rst"] else 0x08)
            fr = frame(src, dst, sp, dp, seq[side], ack[side], flags, b"x" * p["plen"], ident)
            ident += 1
            seq[side] += p["plen"] + (1 if p["fin"] else 0)
            ack[other] = seq[side]
            frames.append((p["t"], fr))
    frames.sort(key=lambda x: x[0])
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in frames:
            sec = int(t); usec = int(round((t - sec) * 1e6))
            if usec >= 1000000: sec, usec = sec + 1, usec - 1000000
            f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr))); f.write(fr)

def dump_json(path, conns):
    slim = [{"port": c["port"], "kind": c["kind"],
             "packets": [{"t": p["t"], "side": p["side"], "bytes": p["bytes"],
                          "fin": p["fin"], "rst": p["rst"]} for p in c["packets"]]} for c in conns]
    with open(path, "w") as f: json.dump({"connections": slim}, f)

def side_index(pkts, side):
    return [i for i, p in enumerate(pkts) if p["side"] == side]

def find_window(pkts, idxs, k, target):
    if k == 0: return "empty" if target == 0 else None
    if k > len(idxs): return None
    pref = [0]
    for i in idxs: pref.append(pref[-1] + pkts[i]["bytes"])
    lo, hi, hit = 0, len(idxs) - k, None
    while lo <= hi:
        mid = (lo + hi) // 2
        sm = pref[mid + k] - pref[mid]
        if sm == target: hit = mid; break
        if sm < target: lo = mid + 1
        else: hi = mid - 1
    return hit

def run_stats(pkts, a, b):
    cp = cb = sp = sb = 0
    for p in pkts[a:b + 1]:
        if p["side"] == "c": cp += 1; cb += p["bytes"]
        else: sp += 1; sb += p["bytes"]
    return cp, cb, sp, sb

def locate_row(pkts, row):
    kc, bc, ks, bs = row
    c_idx, s_idx = side_index(pkts, "c"), side_index(pkts, "s")
    wc, ws = find_window(pkts, c_idx, kc, bc), find_window(pkts, s_idx, ks, bs)
    if wc is None or ws is None: return []
    starts, ends = [], []
    if wc != "empty": starts.append(c_idx[wc]); ends.append(c_idx[wc + kc - 1])
    if ws != "empty": starts.append(s_idx[ws]); ends.append(s_idx[ws + ks - 1])
    if not starts: return []
    a, b = min(starts), max(ends)
    return [(a, b)] if run_stats(pkts, a, b) == (kc, bc, ks, bs) else []

def match_conn(pkts, rows):
    runs, pos = [], 0
    for row in rows:
        hits = [ab for ab in locate_row(pkts, row) if ab[0] >= pos]
        if len(hits) != 1: return None
        runs.append(hits[0]); pos = hits[0][1] + 1
    covered = [False] * len(pkts)
    for a, b in runs:
        for i in range(a, b + 1): covered[i] = True
    return runs, covered

def row_tuple(r):
    return (int(r["client_packets"]), int(r["client_bytes"]),
            int(r["server_packets"]), int(r["server_bytes"]))

def collect(conns, rows_by_port):
    events, uncovered, amb, eid = [], {k: 0 for k in KINDS}, 0, 0
    for c in conns:
        pkts, rows = c["packets"], rows_by_port.get(c["port"], [])
        got = match_conn(pkts, [row_tuple(r) for r in rows])
        if got is None:
            amb += 1; continue
        runs, covered = got
        uncovered[c["kind"]] += covered.count(False)
        starts = {a for a, _ in runs}
        row_a = 0; row_t0, prev_t, fins, rst_t, seen_row = pkts[0]["t"], pkts[0]["t"], [], None, False
        for i, p in enumerate(pkts):
            if i == 0 and p["fin"]: fins.append(p["t"])
            if i == 0 and p["rst"]: rst_t = p["t"]
            if i == 0:
                seen_row = 0 in starts; continue
            lt = {x: max((q["t"] for q in pkts[row_a:i] if q["side"] == x), default=None) for x in "cs"} if i - row_a < 400 else {x: next((q["t"] for q in reversed(pkts[row_a:i]) if q["side"] == x), None) for x in "cs"}
            mine, oth = lt[p["side"]], lt["s" if p["side"] == "c" else "c"]
            clocks = {"side": None if mine is None else p["t"] - mine, "other": None if oth is None else p["t"] - oth, "gap": p["t"] - prev_t, "row": (p["t"] - row_t0) if seen_row else None,
                      "fin1": (p["t"] - fins[0]) if fins else None,
                      "fin2": (p["t"] - fins[1]) if len(fins) >= 2 else None,
                      "rst": (p["t"] - rst_t) if rst_t is not None else None}
            state = {"always": True, "anyFIN": bool(fins), "bothFIN": len(fins) >= 2, "anyRST": rst_t is not None}
            cut = i in starts
            events.append({"id": eid, "cut": cut, "clock": clocks, "state": state,
                           "port": c["port"], "i": i, "kind": c["kind"]})
            eid += 1
            if cut: row_a, row_t0, seen_row, fins, rst_t = i, p["t"], True, [], None      # a new row knows nothing of the old one
            if p["fin"]: fins.append(p["t"])
            if p["rst"]: rst_t = p["t"]
            prev_t = p["t"]
        if 0 in starts: seen_row = True
    return events, uncovered, amb

def pair_eval(events, state, clock, explained):
    """the threshold X with the most cuts explained minus packets that contradict it; A = smallest clock with a cut, B = largest clock below which nothing else is known"""
    pts = [(e["clock"][clock], e["cut"], e["id"]) for e in events if e["state"][state] and e["clock"][clock] is not None and not (e["cut"] and e["id"] in explained)]
    pts.sort(key=lambda p: (-p[0], p[1])); best, score, i = None, 0, 0
    while i < len(pts):
        j = i
        while j < len(pts) and pts[j][0] == pts[i][0]: score += 1 if pts[j][1] else -1; j += 1
        if pts[i][1] or any(p[1] for p in pts[i:j]):
            if best is None or score > best[0]: best = (score, pts[i][0], j)
        i = j
    if best is None or best[0] <= 0: return None
    top = pts[:best[2]]; ids = [p[2] for p in top if p[1]]; nocut = [p[0] for p in pts if not p[1]]
    A, B = best[1], max([v for v in nocut if v < best[1]], default=0.0)
    high = max(nocut, default=0.0); low = min(p[0] for p in pts if p[1])
    lo, hi = min(A, low), max(A, high)
    near = [p for p in pts if A * .9 <= p[0] <= A * 1.1]
    return {"state": state, "clock": clock, "A": A, "B": B, "ids": ids, "n": len(ids), "contra": len(top) - len(ids), "zone_c": sum(p[1] for p in near), "zone_n": sum(not p[1] for p in near), "score": best[0]}

def learn_events(events):
    explained, rules = set(), []
    left = {e["id"] for e in events if e["cut"]}
    while left:
        best = None
        for st in STATES:
            for ck in CLOCKS:
                ev = pair_eval(events, st, ck, explained)
                if ev is None or ev["n"] == 0: continue
                key = (ev["score"], -ev["contra"], -ev["A"])
                if best is None or key > best[0]: best = (key, ev)
        if best is None: break
        ev = best[1]
        explained.update(ev["ids"]); left -= set(ev["ids"]); rules.append(ev)
    return rules, [e for e in events if e["cut"] and e["id"] not in explained]

def print_learn(rules, leftover, uncovered, amb):
    print("ambiguous_or_unmatched_connections", amb)
    for r in rules:
        print("%s %s cuts seen from %.6f s, no cut up to %.6f s, explained %d, against %d, within 10 percent of it: cut %d, no cut %d"
              % (r["state"], r["clock"], r["A"], r["B"], r["n"], r["contra"], r["zone_c"], r["zone_n"]))
    print("unexplained_cuts", len(leftover))
    for e in leftover:
        print("  port", e["port"], "packet", e["i"], "kind", e["kind"])
    print("packets_in_no_row_by_kind")
    for k in KINDS: print(" ", k, uncovered[k])

def learn_files(rows_path, out_path):
    with open(rows_path) as f: rows = json.load(f)
    with open(out_path) as f: meta = json.load(f)
    by_port = {}
    for r in rows: by_port.setdefault(int(r["port"]), []).append(r)
    events, uncovered, amb = collect(meta["connections"], by_port)
    rules, leftover = learn_events(events)
    print_learn(rules, leftover, uncovered, amb)
    return rules, leftover, uncovered, amb

def emit_row(rows, port, pkts):
    cp = cb = sp = sb = 0
    for p in pkts:
        if p["side"] == "c": cp += 1; cb += p["bytes"]
        else: sp += 1; sb += p["bytes"]
    rows.append({"port": port, "client_packets": cp, "client_bytes": cb,
                 "server_packets": sp, "server_bytes": sb})

def simulate(conns, spec, periodic):
    rows = []
    idle, total, fin_lim, rst_now = spec
    for c in conns:
        cur, t0, prev, fins, rst, expired = [], None, None, [], None, False
        next_chk = 5.0 * math.ceil(c["packets"][0]["t"] / 5.0)
        if next_chk <= c["packets"][0]["t"]: next_chk += 5.0
        for p in c["packets"]:
            if periodic and total is not None and t0 is not None:
                while next_chk <= p["t"]:
                    if (next_chk - t0) > total: expired = True
                    next_chk += 5.0
            cut = False
            if cur:
                if idle is not None and (p["t"] - prev) > idle: cut = True
                if (not periodic) and total is not None and (p["t"] - t0) > total: cut = True
                if periodic and expired: cut = True
                if fin_lim is not None and len(fins) >= 2 and (p["t"] - fins[0]) > fin_lim: cut = True
                if rst_now and rst is not None: cut = True
            if cut:
                emit_row(rows, c["port"], cur); cur, t0, expired, fins, rst = [], None, False, [], None
            if t0 is None: t0 = p["t"]
            cur.append(p); prev = p["t"]
            if p["fin"]: fins.append(p["t"])
            if p["rst"]: rst = p["t"]
        if cur: emit_row(rows, c["port"], cur)
    return rows

def pick_rule(rules, state, clock):
    for r in rules:
        if r["state"] == state and r["clock"] == clock or state == "anyRST" and "rst" in (r["clock"], r["state"][3:].lower()): return r      # after a RST all clocks start together
    return None

def enclose(rule, true):
    return rule is not None and rule["B"] <= true + 1e-6 and rule["A"] + 1e-6 >= true

def selftest(seed):
    conns = make_conns(seed)
    cases = [
        ("idle300_total1800", (300.0, 1800.0, None, False),
         [("always", "gap", 300.0), ("always", "row", 1800.0)]),
        ("idle60_total120_fin10", (60.0, 120.0, 10.0, False),
         [("always", "gap", 60.0), ("always", "row", 120.0), ("bothFIN", "fin1", 10.0)]),
        ("rst_at_once", (None, None, None, True),
         [("anyRST", "rst", 0.0)]),
    ]
    print("case mode state clock true B A enclose unsure_cut unsure_nocut")
    for name, spec, expect in cases:
        for periodic in (False, True):
            rows = simulate(conns, spec, periodic)
            by_port = {}
            for r in rows: by_port.setdefault(r["port"], []).append(r)
            events, uncovered, amb = collect(conns, by_port)
            rules, leftover = learn_events(events)
            mode = "periodic5" if periodic else "exact"
            unsure = 0
            for st, ck, true in expect:
                rule = pick_rule(rules, st, ck)
                ok = enclose(rule, true) if not periodic or ck != "row" else (rule is not None)
                if rule: unsure += rule["zone_c"] + rule["zone_n"]
                B = rule["B"] if rule else float("nan")
                A = rule["A"] if rule else float("nan")
                zc = rule["zone_c"] if rule else 0
                zn = rule["zone_n"] if rule else 0
                print("%s %s %s %s %.3f %.6f %.6f %s %d %d" % (name, mode, st, ck, true, B, A, ok, zc, zn))
                if not periodic:
                    assert enclose(rule, true), (name, st, ck, rule)
            if periodic:
                row_rules = [pick_rule(rules, st, ck) for st, ck, _ in expect if ck == "row"]
                if row_rules:
                    rr = row_rules[0]
                    assert rr is not None and (rr["zone_c"] + rr["zone_n"]) > 0
            assert amb == 0 and (periodic or not leftover); print("   cuts not explained", len(leftover))
    print("selftest_ok")

def main():
    if len(sys.argv) < 3:
        sys.stderr.write("usage: endtime.py make SEED OUT.pcap OUT.json | learn ROWS.json OUT.json | selftest SEED\n")
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "make" and len(sys.argv) == 5:
        conns = make_conns(int(sys.argv[2])); write_pcap(sys.argv[3], conns); dump_json(sys.argv[4], conns)
    elif cmd == "learn" and len(sys.argv) == 4:
        learn_files(sys.argv[2], sys.argv[3])
    elif cmd == "selftest" and len(sys.argv) == 3:
        selftest(int(sys.argv[2]))
    else:
        sys.exit(2)

if __name__ == "__main__":
    main()
