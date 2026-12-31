"""N6 Tuesday inversion. Rules are read from n6_rules.json. Stored rebuild is not regenerated."""
import collections
import hashlib
import json
import pathlib
import struct
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "auto" / "g4"), str(ROOT / "auto" / "r3"), str(ROOT / "n3_novelty")]

from n6lib import LEARNED_19, PASS_MARK, apply_repeats, apply_repeats_equal, compared_columns, compensate_bytes, rewrite_handshake, rewrite_syn_repeats, row_matches
from n6lib import _assign_seq, choose_repeat_lengths, ip_identification, park_side_bytes, realize_repeats, repeat_lengths_for_icmp
import socket

PLAN = json.load(open(ROOT / "auto/g4/tue_nprobe.json"))
ORIG = json.load(open(ROOT / "repair3/np_Tuesday.json"))
RULES = json.load(open(HERE / "n6_rules.json"))
WORK = HERE / "work"
WORK.mkdir(exist_ok=True)
LIMIT = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else len(PLAN)

sys.argv_saved = sys.argv
sys.argv = ["bridge4.py", "nprobe", "0", "x"]
import bridge4 as b
import gsolve
import probe3

sys.argv = sys.argv_saved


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
        a, c = r[26:30], r[30:34]
        k = (a, sp, c, dp)
        rev = (c, dp, a, sp)
        pkt = (s + u / 1e6, sq)
        if rev in found:
            found[rev].append(pkt)
        else:
            found.setdefault(k, []).append(pkt)
    return found


def ip4(raw):
    return ".".join(str(x) for x in raw)


def key_of(row):
    return (
        row["IPV4_SRC_ADDR"],
        int(float(row["L4_SRC_PORT"])),
        row["IPV4_DST_ADDR"],
        int(float(row["L4_DST_PORT"])),
    )


def original_rows():
    id_to_key = {}
    for (a, sp, c, dp), pk in connections(ROOT / "repair3/Tuesday.pcap").items():
        hid = hashlib.md5(f"Tuesday{pk[0][0]}{pk[0][1]}".encode()).hexdigest()
        id_to_key[hid] = (ip4(a), sp, ip4(c), dp)
    orig_ix = collections.defaultdict(list)
    for r in ORIG:
        orig_ix[key_of(r)].append(r)
    out = []
    for item in PLAN[:LIMIT]:
        key = id_to_key.get(item["id"])
        rows = orig_ix.get(key, []) if key else []
        if not rows and key:
            rows = orig_ix.get((key[2], key[3], key[0], key[1]), [])
        out.append(rows[0] if len(rows) == 1 else None)
    return out


def _checksum(buf):
    if len(buf) % 2:
        buf += b"\0"
    total = sum(struct.unpack("!%dH" % (len(buf) // 2), buf))
    total = (total >> 16) + (total & 65535)
    return ~(total + (total >> 16)) & 65535


def frame_with_options(seq, ack, flags, win, ttl, tos, ip_len, sport, dport, src, dst, ip_id=1):
    tcp_len = int(ip_len) - 20
    if tcp_len < 20 or tcp_len % 4 or tcp_len > 60:
        raise ValueError(f"option frame needs a TCP header length in 20..60, got IP length {ip_len}")
    opts = b"\x01" * (tcp_len - 20)
    doff = tcp_len // 4
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (doff << 12) | flags, win, 0, 0) + opts
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = tcp[:16] + struct.pack("!H", _checksum(a + b + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, tos, int(ip_len), int(ip_id), 0x4000, ttl, 6, 0) + a + b
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0" + ip + tcp


def write_pcap(path, frames):
    frames = sorted(frames, key=lambda x: (x[0], x[1]))
    with open(path, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for us, _, raw in frames:
            w.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)


def realize_target(packets, target):
    if packets is None or target is None:
        return None
    client_retx = int(float(target["RETRANSMITTED_IN_PKTS"]))
    server_retx = int(float(target["RETRANSMITTED_OUT_PKTS"]))
    if int(float(target["CLIENT_TCP_FLAGS"])) == 2 and client_retx > 0:
        return rewrite_syn_repeats(packets, target)
    client_lat = float(target["CLIENT_NW_LATENCY_MS"])
    server_lat = float(target["SERVER_NW_LATENCY_MS"])
    out = packets
    if client_lat > 0 or server_lat > 0:
        out = rewrite_handshake(out, client_lat, server_lat)
    if out is None:
        return None
    shortest = int(float(target["SHORTEST_FLOW_PKT"]))
    longest = int(float(target["LONGEST_FLOW_PKT"]))
    in_bytes = int(float(target["IN_BYTES"]))
    out_bytes = int(float(target["OUT_BYTES"]))
    if client_retx > 0:
        allow_rst = (int(float(target["CLIENT_TCP_FLAGS"])) & 4) != 0
        client_n = sum(1 for p in out if p["side"] == "client")
        other = [int(p["IP length"]) for p in out if p["side"] == "server"]
        lengths = choose_repeat_lengths(
            client_retx,
            target["ICMP_IPV4_TYPE"],
            shortest,
            longest,
            allow_rst,
            client_n,
            other,
            in_bytes,
        )
        if lengths is None:
            parked = _park_extremes_for_other_side(out, "server", out_bytes, shortest, longest)
            if parked is not None:
                out = parked
                other = [int(p["IP length"]) for p in out if p["side"] == "server"]
                lengths = choose_repeat_lengths(
                    client_retx,
                    target["ICMP_IPV4_TYPE"],
                    shortest,
                    longest,
                    allow_rst,
                    client_n,
                    other,
                    in_bytes,
                )
        if lengths is None:
            lengths = repeat_lengths_for_icmp(client_retx, target["ICMP_IPV4_TYPE"], longest, allow_rst, shortest=shortest)
        if lengths is None:
            return None
        realized = realize_repeats(out, "client", lengths, shortest, longest, in_bytes)
        if realized is None:
            parked = _park_extremes_for_other_side(out, "server", out_bytes, shortest, longest)
            if parked is None:
                return None
            realized = realize_repeats(parked, "client", lengths, shortest, longest, in_bytes)
        out = realized
        if out is None:
            return None
    if server_retx > 0:
        server_len = max(41, shortest)
        if server_len > longest:
            return None
        realized = realize_repeats(out, "server", [server_len] * server_retx, shortest, longest, out_bytes)
        if realized is None:
            parked = _park_extremes_for_other_side(out, "client", in_bytes, shortest, longest)
            if parked is None:
                return None
            realized = realize_repeats(parked, "server", [server_len] * server_retx, shortest, longest, out_bytes)
        out = realized
        if out is None:
            return None
    if out is not None and client_retx == 0:
        out = compensate_bytes(out, "client", in_bytes, shortest, longest)
    if out is not None and server_retx == 0:
        out = compensate_bytes(out, "server", out_bytes, shortest, longest)
    if out is None:
        return None
    if not any(int(p["IP length"]) == shortest for p in out) or not any(int(p["IP length"]) == longest for p in out):
        parked = _park_missing_extremes(out, "server", out_bytes, shortest, longest)
        if parked is None:
            parked = _park_missing_extremes(out, "client", in_bytes, shortest, longest)
        out = parked
    if out is None:
        return None
    return stamp_recorded_marks(out, target)


def _resolve_repeat_source(packet, packets, mapping):
    source = packet.get("repeat_source")
    if source is None:
        return None
    if id(source) in mapping:
        return mapping[id(source)]
    if any(source is candidate for candidate in packets):
        return source
    for candidate in packets:
        if candidate.get("repeat"):
            continue
        if candidate.get("side") != packet.get("side"):
            continue
        if int(candidate.get("IP length", -1)) != int(source.get("IP length", -2)):
            continue
        if "seq" in candidate and "seq" in source and int(candidate["seq"]) != int(source["seq"]):
            continue
        return candidate
    return source


def stamp_recorded_marks(packets, target):
    mapping = {}
    out = []
    for packet in packets:
        copied = dict(packet)
        mapping[id(packet)] = copied
        out.append(copied)
    for copied in out:
        copied["repeat_source"] = _resolve_repeat_source(copied, out, mapping)
    ordered = sorted(out, key=lambda p: p["us"])
    client = [p for p in ordered if p["side"] == "client"]
    server = [p for p in ordered if p["side"] == "server"]
    if not client:
        return out
    syn = client[0] if int(client[0]["flags"]) & 2 else None
    synack = None
    if syn is not None:
        synack = next((p for p in server if (int(p["flags"]) & 2) and (int(p["flags"]) & 16)), None)
    ack = None
    if syn is not None and synack is not None:
        ack = next((p for p in client if int(p["us"]) > int(syn["us"]) and (int(p["flags"]) & 16) and not (int(p["flags"]) & 2)), None)
    if syn is not None:
        syn["flags"] = 2
        if "TCP_WIN_MIN_IN" in target:
            syn["window"] = int(float(target["TCP_WIN_MIN_IN"]))
    if synack is not None:
        synack["flags"] = 18
    if ack is not None:
        moved = int(ack["flags"]) & ~16
        ack["flags"] = 16
        if moved:
            for packet in client:
                if packet is syn or packet is ack or packet.get("repeat"):
                    continue
                packet["flags"] = int(packet["flags"]) | moved
                break
        if synack is not None and int(ack["us"]) <= int(synack["us"]):
            ack["us"] = int(synack["us"]) + 1
    if "TCP_WIN_MAX_IN" in target and client:
        want_max = int(float(target["TCP_WIN_MAX_IN"]))
        if all(int(p["window"]) != want_max for p in client):
            for packet in client:
                if packet is syn or packet is ack or packet.get("repeat"):
                    continue
                packet["window"] = want_max
                break
    if "MIN_TTL" in target and "MAX_TTL" in target and len(client) > 1:
        min_ttl = int(float(target["MIN_TTL"]))
        max_ttl = int(float(target["MAX_TTL"]))
        for packet in client[1:]:
            ttl = int(packet["TTL"])
            if ttl < min_ttl or ttl > max_ttl:
                packet["TTL"] = min_ttl
        if all(int(p["TTL"]) != max_ttl for p in client[1:]):
            client[-1]["TTL"] = max_ttl
        if min_ttl != max_ttl and all(int(p["TTL"]) != min_ttl for p in client[1:]):
            client[1]["TTL"] = min_ttl
    return align_repeat_headers(sorted(out, key=lambda p: p["us"]), target)


def align_repeat_headers(packets, target):
    out = packets
    before_flags = 0
    for packet in out:
        if packet["side"] == "client":
            before_flags |= int(packet["flags"])
    min_ttl = int(float(target["MIN_TTL"])) if "MIN_TTL" in target else None
    max_ttl = int(float(target["MAX_TTL"])) if "MAX_TTL" in target else None
    for packet in out:
        if not packet.get("repeat"):
            continue
        source = packet.get("repeat_source")
        if source is None:
            continue
        if (int(packet["IP length"]) == 40 or int(source["IP length"]) == 40) and not (int(source["flags"]) & 2):
            source["flags"] = 4
            packet["flags"] = 4
        else:
            packet["flags"] = int(source["flags"])
            if int(source["flags"]) & 2:
                packet["flags"] = 2
                source["flags"] = 2
        packet["window"] = int(source["window"])
        packet["seq"] = int(source["seq"])
        source_ttl = int(source["TTL"])
        if min_ttl is not None and (source_ttl < min_ttl or (max_ttl is not None and source_ttl > max_ttl)):
            packet["TTL"] = min_ttl
        else:
            packet["TTL"] = source_ttl
    client = sorted([p for p in out if p["side"] == "client"], key=lambda p: p["us"])
    have_flags = 0
    for packet in client:
        have_flags |= int(packet["flags"])
    missing = before_flags & ~have_flags
    if missing:
        for packet in client:
            if packet.get("repeat") or (int(packet["flags"]) & 2):
                continue
            packet["flags"] = int(packet["flags"]) | missing
            break
    if "TCP_WIN_MAX_IN" in target and client:
        want_max = int(float(target["TCP_WIN_MAX_IN"]))
        if all(int(p["window"]) != want_max for p in client):
            for packet in client:
                if packet.get("repeat") or (int(packet["flags"]) & 2):
                    continue
                packet["window"] = want_max
                break
        for packet in out:
            source = packet.get("repeat_source")
            if packet.get("repeat") and source is not None:
                packet["window"] = int(source["window"])
    if "TCP_WIN_MIN_IN" in target and client:
        want_min = int(float(target["TCP_WIN_MIN_IN"]))
        want_max = int(float(target["TCP_WIN_MAX_IN"])) if "TCP_WIN_MAX_IN" in target else None
        client = sorted([p for p in out if p["side"] == "client"], key=lambda p: p["us"])
        if want_max is not None and want_min == want_max:
            for packet in client:
                if int(packet["window"]) != 0:
                    packet["window"] = want_min
        else:
            for packet in client:
                if int(packet["window"]) == 0:
                    continue
                if int(packet["window"]) != want_min:
                    packet["window"] = want_min
                    source = packet.get("repeat_source")
                    if packet.get("repeat") and source is not None:
                        source["window"] = want_min
                break
        for packet in out:
            source = packet.get("repeat_source")
            if packet.get("repeat") and source is not None:
                packet["window"] = int(source["window"])
    return sorted(out, key=lambda p: p["us"])


def _park_extremes_for_other_side(packets, side, target_bytes, shortest, longest):
    side_lengths = [int(p["IP length"]) for p in packets if p["side"] == side]
    place_short = shortest not in side_lengths
    place_long = longest not in side_lengths
    if not place_short and not place_long:
        return packets
    parked = park_side_bytes(packets, side, target_bytes, shortest, longest, place_short, place_long)
    if parked is not None:
        return parked
    if place_short:
        parked = park_side_bytes(packets, side, target_bytes, shortest, longest, True, False)
        if parked is not None:
            return parked
    if place_long:
        return park_side_bytes(packets, side, target_bytes, shortest, longest, False, True)
    return None


def _park_missing_extremes(packets, side, target_bytes, shortest, longest):
    lengths = [int(p["IP length"]) for p in packets]
    place_short = shortest not in lengths
    place_long = longest not in lengths
    if not place_short and not place_long:
        return packets
    return _park_extremes_for_other_side(packets, side, target_bytes, shortest, longest)


def fallback_packets(packets, target):
    if packets is None or target is None:
        return None
    if int(float(target["CLIENT_TCP_FLAGS"])) == 2 and int(float(target["RETRANSMITTED_IN_PKTS"])) > 0:
        return rewrite_syn_repeats(packets, target)
    client_lat = float(target["CLIENT_NW_LATENCY_MS"])
    server_lat = float(target["SERVER_NW_LATENCY_MS"])
    out = packets
    if client_lat > 0 or server_lat > 0:
        out = rewrite_handshake(out, client_lat, server_lat)
    if out is None:
        return None
    out = apply_repeats_equal(out, "client", int(float(target["RETRANSMITTED_IN_PKTS"])))
    if out is None:
        return None
    out = apply_repeats_equal(out, "server", int(float(target["RETRANSMITTED_OUT_PKTS"])))
    if out is None:
        return None
    out = compensate_bytes(
        out,
        "client",
        int(float(target["IN_BYTES"])),
        int(float(target["SHORTEST_FLOW_PKT"])),
        int(float(target["LONGEST_FLOW_PKT"])),
    )
    if out is None:
        return None
    out = compensate_bytes(
        out,
        "server",
        int(float(target["OUT_BYTES"])),
        int(float(target["SHORTEST_FLOW_PKT"])),
        int(float(target["LONGEST_FLOW_PKT"])),
    )
    if out is None:
        return None
    return stamp_recorded_marks(out, target)


def build():
    learned = RULES["rules"]
    needed = [
        "CLIENT_NW_LATENCY_MS",
        "SERVER_NW_LATENCY_MS",
        "RETRANSMITTED_IN_PKTS",
        "RETRANSMITTED_OUT_PKTS",
        "ICMP_TYPE",
    ]
    if any(learned.get(c) is None for c in needed):
        raise SystemExit("needed N6 rules are not unique; inversion not started")
    targets = original_rows()
    frames = []
    plan = []
    built = 0
    failed = 0
    slowest = 0.0
    for i, item in enumerate(PLAN[:LIMIT]):
        target = targets[i]
        row = dict(item["row"])
        t0 = time.time()
        sol = gsolve.solve(
            {c: b.rules[c] for c in row},
            b.BL,
            b.E2,
            row,
            max_packets=200,
            max_steps=20000,
            ranges=b.RG,
            limits=b.LIM,
        )
        slowest = max(slowest, time.time() - t0)
        packets = sol.get("packets") if sol["status"] == "BUILT" else None
        base_packets = packets
        if not packets or target is None:
            failed += 1
            plan.append(dict(id=item["id"], port=10000 + i, built=False))
            continue
        packets = realize_target(base_packets, target)
        if packets is None:
            packets = fallback_packets(base_packets, target)
        if packets is None or len(packets) > 200:
            failed += 1
            plan.append(dict(id=item["id"], port=10000 + i, built=False))
            continue
        port = 10000 + i
        packets = sorted(packets, key=lambda p: p["us"])
        if any("seq" not in p for p in packets):
            _assign_seq(packets)
        nxt = {"client": 1000, "server": 5000}
        for pkt_index, pkt in enumerate(packets):
            side_name = pkt["side"]
            side = int(side_name == "server")
            flags = int(pkt["flags"])
            other = "server" if side_name == "client" else "client"
            spec = dict(
                seq=int(pkt["seq"]),
                ack=nxt[other] if flags & 16 else 0,
                fl=flags,
                win=int(pkt["window"]),
                pay=int(pkt["IP length"]) - 40,
                tos=int(pkt["TOS byte"]),
                id=ip_identification(pkt_index),
                ttl=int(pkt["TTL"]),
            )
            span = spec["pay"] + (1 if flags & 2 else 0) + (1 if flags & 1 else 0)
            end = (spec["seq"] + span) & 0xFFFFFFFF
            if span and ((end - nxt[side_name]) & 0xFFFFFFFF) < 0x80000000:
                nxt[side_name] = end
            addr = ("10.1.0.1", "10.2.0.1", port, 5555)
            ends = addr if side == 0 else (addr[1], addr[0], addr[3], addr[2])
            ip_len = int(pkt["IP length"])
            if int(pkt.get("payload", -1)) == 0 and ip_len > 40 and (ip_len - 20) % 4 == 0 and ip_len <= 80:
                raw = frame_with_options(
                    int(pkt["seq"]),
                    int(pkt.get("ack", nxt[other] if flags & 16 else 0)),
                    flags,
                    int(pkt["window"]),
                    int(pkt["TTL"]),
                    int(pkt["TOS byte"]),
                    ip_len,
                    ends[2],
                    ends[3],
                    ends[0],
                    ends[1],
                    ip_identification(pkt_index),
                )
            else:
                raw = probe3.frame(spec, *ends)
            frames.append((int(pkt["us"]), port, raw))
        built += 1
        plan.append(dict(id=item["id"], port=port, built=True))
    tag = "n6a_nprobe" if LIMIT == len(PLAN) else f"n6a_nprobe_smoke{LIMIT}"
    write_pcap(WORK / f"{tag}.pcap", frames)
    json.dump(plan, open(WORK / f"{tag}_plan.json", "w"))
    summary = dict(rows=LIMIT, built=built, failed=failed, packets=len(frames), slowest_solve_s=slowest)
    json.dump(summary, open(WORK / f"{tag}_solve.json", "w"), indent=2)
    print(json.dumps(summary))


def score():
    tag = "n6a_nprobe" if LIMIT == len(PLAN) else f"n6a_nprobe_smoke{LIMIT}"
    reb_path = WORK / f"np_{tag}.json"
    plan = json.load(open(WORK / f"{tag}_plan.json"))
    reb_rows = json.load(open(reb_path))
    targets = original_rows()
    cols = compared_columns(list(ORIG[0]))
    reb_by_port = collections.defaultdict(list)
    for r in reb_rows:
        ports = {int(float(r["L4_SRC_PORT"])), int(float(r["L4_DST_PORT"]))}
        client = min(p for p in ports if p != 5555)
        reb_by_port[client].append(r)
    full = learned = 0
    miss = collections.Counter()
    for i, item in enumerate(plan):
        want_row = targets[i]
        reb = reb_by_port.get(item["port"], [])
        if want_row is None or len(reb) != 1 or not item.get("built"):
            miss["unbuilt_or_unmapped"] += 1
            continue
        want = {c: float(want_row[c]) for c in cols}
        got = {c: float(reb[0][c]) for c in cols}
        if row_matches(want, got, cols):
            full += 1
        else:
            miss.update(c for c in cols if not row_matches(want, got, [c]))
        if row_matches(
            {c: float(want_row[c]) for c in LEARNED_19},
            {c: float(reb[0][c]) for c in LEARNED_19},
            LEARNED_19,
        ):
            learned += 1
    out = dict(
        rows=len(plan),
        match27=full,
        match19=learned,
        pass_2970=full >= PASS_MARK and len(plan) == 3000,
        misses=dict(miss),
        columns=len(cols),
    )
    json.dump(out, open(HERE / f"{tag}.json", "w"), indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "build":
        build()
    elif mode == "score":
        score()
    else:
        raise SystemExit("usage: n6_invert.py build|score [limit]")
