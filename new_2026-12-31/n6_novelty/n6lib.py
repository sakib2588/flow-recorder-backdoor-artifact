"""N6 helpers. Frozen matching is auto/r3/infer.same. Frozen files are not edited."""
import math
import pathlib
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "auto" / "r3"))
import infer  # frozen; not edited

PASS_MARK = 2970
IDLE_US = 60_000_000
IDENT = {
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "PROTOCOL",
}
with open(ROOT / "auto/r3/nprobe.txt") as _fh:
    LEARNED_19 = [line.split()[0] for line in _fh if " FOUND " in line]


def compared_columns(names):
    return [n for n in names if n not in IDENT]


def probe_split(flows):
    return list(flows[:32]), list(flows[32:48])


def same(got, want):
    if got is None or want is None:
        return got is None and want is None
    try:
        if math.isnan(float(got)) or math.isnan(float(want)):
            return math.isnan(float(got)) and math.isnan(float(want))
    except (TypeError, ValueError):
        return False
    return bool(infer.same(np.array([float(got)]), np.array([float(want)]))[0])


def choose_rule(train, held, column, hypotheses):
    matched = []
    for name, fn in hypotheses.items():
        if all(same(fn(row), row[column]) for row in train) and all(
            same(fn(row), row[column]) for row in held
        ):
            matched.append(name)
    if len(matched) == 1:
        return matched[0]
    return None


def latency_value(kind, gap_us):
    if gap_us is None:
        raise ValueError("bare latency does not apply without a handshake gap")
    gap_us = int(gap_us)
    if kind == "zero":
        return 0.0
    if kind == "full":
        return gap_us / 1000.0
    if kind == "half":
        return gap_us / 2000.0
    if kind == "trunc":
        return (gap_us // 2) / 1000.0
    if kind == "round3":
        return round(gap_us / 2000.0, 3)
    raise KeyError(kind)


def latency_prediction(kind, gap_us, or_zero):
    if gap_us is None:
        if or_zero:
            return 0.0
        return None
    return latency_value(kind, gap_us)


def retransmission_counts(packets, side):
    ordered = sorted(packets, key=lambda p: p.get("us", 0))
    nxt = None
    behind = 0
    seen = set()
    repeated = 0
    for p in ordered:
        if p["side"] != side:
            continue
        payload = int(p["payload"])
        flags = int(p["flags"])
        seq = int(p["seq"])
        span = payload + (1 if flags & 2 else 0) + (1 if flags & 1 else 0)
        if payload:
            key = (seq, payload)
            if key in seen:
                repeated += 1
            else:
                seen.add(key)
        if span == 0:
            continue
        if nxt is None:
            nxt = (seq + span) & 0xFFFFFFFF
            continue
        diff = (seq - nxt) & 0xFFFFFFFF
        if diff > 0x7FFFFFFF:
            behind += 1
        else:
            end = (seq + span) & 0xFFFFFFFF
            adv = (end - nxt) & 0xFFFFFFFF
            if adv < 0x80000000:
                nxt = end
    return behind, repeated


def row_matches(want, got, cols):
    return all(same(got[c], want[c]) for c in cols)


def ip_identification(index):
    return int(index) + 1


def repeat_length_for_icmp(lengths, count, icmp):
    if count <= 0:
        return None
    target = int(icmp) % 256
    seen = []
    for length in lengths:
        length = int(length)
        if length not in seen:
            seen.append(length)
    for length in seen:
        if lengths.count(length) >= count + 1 and (length * count) % 256 == target:
            return length
    return None


def short_repeat_flags(length, icmp):
    if int(length) == 40 and int(icmp) % 256 == 40:
        return 4
    return 0


def keepalive_probe(syn_seq, ack, window, ttl, us):
    return {
        "side": "client",
        "seq": int(syn_seq),
        "ack": int(ack),
        "flags": 16,
        "IP length": 41,
        "payload": 1,
        "window": int(window),
        "TTL": int(ttl),
        "TOS byte": 0,
        "us": int(us),
    }


def gap_us_for_latency(latency_ms):
    thousandths = int(round(float(latency_ms) * 1000.0))
    return thousandths * 2


def _copy_packets(packets):
    mapping = {}
    out = []
    for packet in packets:
        copied = dict(packet)
        mapping[id(packet)] = copied
        out.append(copied)
    for copied in out:
        source = copied.get("repeat_source")
        if source is not None and id(source) in mapping:
            copied["repeat_source"] = mapping[id(source)]
    return out


def _flag_or(packets, side):
    value = 0
    for p in packets:
        if p["side"] == side:
            value |= int(p["flags"])
    return value


def _restore_flags(packets, side, wanted):
    have = _flag_or(packets, side)
    missing = wanted & ~have
    if not missing:
        return True
    for p in packets:
        if p["side"] != side:
            continue
        if (int(p["flags"]) & 2) and not (int(p["flags"]) & 16):
            continue
        p["flags"] = int(p["flags"]) | missing
        return True
    return False


def rewrite_handshake(packets, client_latency_ms, server_latency_ms):
    out = _copy_packets(packets)
    ordered = sorted(out, key=lambda p: p["us"])
    client_idx = [i for i, p in enumerate(ordered) if p["side"] == "client"]
    server_idx = [i for i, p in enumerate(ordered) if p["side"] == "server"]
    if len(client_idx) < 2 or len(server_idx) < 1:
        return None
    syn = ordered[client_idx[0]]
    synack = ordered[server_idx[0]]
    ack = ordered[client_idx[1]]
    want_client = _flag_or(ordered, "client")
    want_server = _flag_or(ordered, "server")
    if (want_client & 2) == 0 or (want_client & 16) == 0:
        return None
    if (want_server & 2) == 0 or (want_server & 16) == 0:
        return None
    t0 = int(syn["us"])
    g1 = gap_us_for_latency(server_latency_ms)
    g2 = gap_us_for_latency(client_latency_ms)
    syn["flags"] = 2
    synack["flags"] = 18
    ack["flags"] = 16
    syn["us"] = t0
    synack["us"] = t0 + g1
    ack["us"] = t0 + g1 + g2
    floor = ack["us"] + 1
    for p in ordered:
        if p is syn or p is synack or p is ack:
            continue
        if int(p["us"]) <= ack["us"]:
            p["us"] = floor
            floor += 1
    if not _restore_flags(ordered, "client", want_client):
        return None
    if not _restore_flags(ordered, "server", want_server):
        return None
    return ordered


def _assign_seq(packets):
    seq = {"client": 1000, "server": 5000}
    for p in sorted(packets, key=lambda p: p["us"]):
        if "seq" not in p:
            p["seq"] = seq[p["side"]]
        span = max(0, int(p["IP length"]) - 40) + (1 if int(p["flags"]) & 2 else 0) + (1 if int(p["flags"]) & 1 else 0)
        seq[p["side"]] = (int(p["seq"]) + span) & 0xFFFFFFFF


def _payload_packets(packets, side):
    ordered = sorted(packets, key=lambda p: p["us"])
    return [
        p
        for p in ordered
        if p["side"] == side and int(p["IP length"]) > 40 and (int(p["flags"]) & 3) == 0
    ]


def _side_gap_ok(packets, side):
    times = sorted(int(p["us"]) for p in packets if p["side"] == side)
    if len(times) < 2:
        return True
    return max(b - a for a, b in zip(times, times[1:])) < IDLE_US


def apply_repeats(packets, side, count):
    if count <= 0:
        out = _copy_packets(packets)
        _assign_seq(out)
        return out
    out = _copy_packets(packets)
    _assign_seq(out)
    payload = _payload_packets(out, side)
    if len(payload) < count + 1:
        return None
    carriers = []
    taken = set()
    for cand in reversed(payload):
        if len(carriers) == count:
            break
        if len(payload) - len(taken) <= 1:
            break
        trial = [p for p in out if id(p) not in taken and id(p) != id(cand)]
        if not _side_gap_ok(trial, side):
            continue
        carriers.append(cand)
        taken.add(id(cand))
    sources = [p for p in payload if id(p) not in taken]
    if len(carriers) < count or not sources:
        return None
    for i, later in enumerate(carriers):
        earlier = sources[i % len(sources)]
        later["IP length"] = earlier["IP length"]
        later["repeat_of"] = id(earlier)
        later["us"] = int(earlier["us"]) + 1000 * (i + 1)
    # Reassign contiguous sequence numbers to packets that are not repeats.
    seq = {"client": 1000, "server": 5000}
    repeats = {id(p) for p in carriers}
    source_seq = {}
    for p in sorted(out, key=lambda p: p["us"]):
        if id(p) in repeats:
            continue
        p["seq"] = seq[p["side"]]
        source_seq[id(p)] = p["seq"]
        span = max(0, int(p["IP length"]) - 40) + (1 if int(p["flags"]) & 2 else 0) + (1 if int(p["flags"]) & 1 else 0)
        seq[p["side"]] = (int(p["seq"]) + span) & 0xFFFFFFFF
    for p in carriers:
        p["seq"] = source_seq[p["repeat_of"]]
        del p["repeat_of"]
    return sorted(out, key=lambda p: p["us"])


def apply_repeats_equal(packets, side, count):
    if count <= 0:
        out = _copy_packets(packets)
        _assign_seq(out)
        return out
    out = _copy_packets(packets)
    _assign_seq(out)
    payload = _payload_packets(out, side)
    by_len = {}
    for p in payload:
        by_len.setdefault(int(p["IP length"]), []).append(p)
    chosen = None
    for length, group in by_len.items():
        if len(group) >= count + 1:
            chosen = group
            break
    if chosen is None:
        return None
    source = chosen[0]
    carriers = chosen[1 : count + 1]
    for i, later in enumerate(carriers):
        later["seq"] = source["seq"]
        later["IP length"] = source["IP length"]
        later["us"] = int(source["us"]) + 1000 * (i + 1)
    for side_name in ("client", "server"):
        if not _side_gap_ok(out, side_name):
            return None
    return sorted(out, key=lambda p: p["us"])


def _option_lengths(shortest, longest, client_must_cover_short):
    lo = max(40, int(shortest) if client_must_cover_short else 40)
    hi = min(int(longest), 80)
    return [length for length in range(lo, hi + 1) if length % 4 == 0 and length >= 40]


def syn_repeat_lengths(count, total, longest, shortest, icmp, client_must_cover_short, client_must_cover_long=True):
    choices = _option_lengths(shortest, longest, client_must_cover_short)
    if count <= 0 or not choices:
        return None
    target_mod = int(icmp) % 256

    def search(left, remain, later_sum, have_long, have_short, picked):
        if left == 0:
            if remain != 0:
                return None
            if client_must_cover_long and not have_long:
                return None
            if client_must_cover_short and not have_short:
                return None
            if later_sum % 256 != target_mod:
                return None
            return picked
        for length in choices:
            if length > remain:
                continue
            min_rest = (left - 1) * choices[0]
            max_rest = (left - 1) * choices[-1]
            if remain - length < min_rest or remain - length > max_rest:
                continue
            nxt_later = later_sum if not picked else later_sum + length
            found = search(
                left - 1,
                remain - length,
                nxt_later,
                have_long or length == int(longest),
                have_short or length == int(shortest),
                picked + [length],
            )
            if found is not None:
                return found
        return None

    return search(count, int(total), 0, False, False, [])


def rewrite_syn_repeats(packets, target):
    if int(float(target["CLIENT_TCP_FLAGS"])) != 2:
        return None
    out = _copy_packets(packets)
    client = [p for p in sorted(out, key=lambda p: p["us"]) if p["side"] == "client"]
    server = [p for p in out if p["side"] == "server"]
    if len(client) != int(float(target["IN_PKTS"])):
        return None
    if int(float(target["RETRANSMITTED_IN_PKTS"])) != max(0, len(client) - 1):
        return None
    server_lengths = [int(p["IP length"]) for p in server]
    longest = int(float(target["LONGEST_FLOW_PKT"]))
    shortest = int(float(target["SHORTEST_FLOW_PKT"]))
    lengths = syn_repeat_lengths(
        len(client),
        int(float(target["IN_BYTES"])),
        longest,
        shortest,
        int(float(target["ICMP_IPV4_TYPE"])),
        shortest not in server_lengths,
        longest not in server_lengths,
    )
    if lengths is None:
        return None
    seq = 1000
    win = int(float(target["TCP_WIN_MIN_IN"])) if "TCP_WIN_MIN_IN" in target else None
    ttl = int(float(target["MAX_TTL"])) if "MAX_TTL" in target else None
    for packet, length in zip(client, lengths):
        packet["flags"] = 2
        packet["seq"] = seq
        packet["IP length"] = length
        packet["payload"] = 0
        packet["tcp_options"] = length - 40
        if win is not None:
            packet["window"] = win
        if ttl is not None:
            packet["TTL"] = ttl
    for packet in server:
        packet["ack"] = seq + 1
        packet["payload"] = 0
    return sorted(out, key=lambda p: p["us"])


def repeat_lengths_for_icmp(count, icmp, longest, allow_rst, shortest=40):
    count = int(count)
    if count <= 0:
        return []
    longest = int(longest)
    shortest = int(shortest)
    target = int(icmp) % 256
    low = max(shortest, 40 if allow_rst else 41)
    if longest < low:
        return None
    for length in range(low, longest + 1):
        if length == 40 and not allow_rst:
            continue
        if (length * count) % 256 == target:
            return [length] * count
    for length in range(max(low, 41), longest + 1):
        need = (target - (length * (count - 1))) % 256
        choices = []
        if allow_rst and need == 40 and shortest <= 40:
            choices.append(40)
        candidate = need if need >= max(low, 41) else need + 256
        while candidate < max(low, 41):
            candidate += 256
        while candidate <= longest:
            if candidate >= max(low, 41):
                choices.append(candidate)
            candidate += 256
        for other in choices:
            return [length] * (count - 1) + [other]
    return None


def _span(packet):
    flags = int(packet["flags"])
    return max(0, int(packet["IP length"]) - 40) + (1 if flags & 2 else 0) + (1 if flags & 1 else 0)


def _reseq_non_repeats(packets):
    seq = {"client": 1000, "server": 5000}
    source_seq = {}
    for packet in sorted(packets, key=lambda p: p["us"]):
        if packet.get("repeat"):
            continue
        packet["seq"] = seq[packet["side"]]
        source_seq[id(packet)] = packet["seq"]
        seq[packet["side"]] = (int(packet["seq"]) + _span(packet)) & 0xFFFFFFFF
    for packet in packets:
        if not packet.get("repeat"):
            continue
        source = None
        for cand in sorted(packets, key=lambda p: p["us"]):
            if cand is packet or cand.get("repeat"):
                continue
            if cand["side"] == packet["side"] and int(cand["IP length"]) == int(packet["IP length"]) and int(cand["us"]) < int(packet["us"]):
                source = cand
                break
        if source is None:
            packet["seq"] = int(packet.get("seq", 1000))
        else:
            packet["seq"] = int(source["seq"])


def _side_times(packets, side):
    return sorted(int(p["us"]) for p in packets if p["side"] == side)


def _gaps_ok(packets):
    for side in ("client", "server"):
        times = _side_times(packets, side)
        if len(times) >= 2 and max(b - a for a, b in zip(times, times[1:])) >= IDLE_US:
            return False
    return True


def _has_length(packets, length):
    return any(int(p["IP length"]) == int(length) for p in packets)


def _restore_extremes(packets, side, shortest, longest):
    if not _has_length(packets, shortest):
        for packet in packets:
            if packet["side"] == side and not packet.get("repeat") and not packet.get("source") and int(packet["IP length"]) != int(longest):
                packet["IP length"] = int(shortest)
                break
    if not _has_length(packets, longest):
        for packet in packets:
            if packet["side"] == side and not packet.get("repeat") and not packet.get("source") and int(packet["IP length"]) != int(shortest):
                packet["IP length"] = int(longest)
                break
    return _has_length(packets, shortest) and _has_length(packets, longest)


def _assign_free_lengths(count, need, shortest, longest, must_short, must_long):
    count = int(count)
    need = int(need)
    shortest = int(shortest)
    longest = int(longest)
    if count < 0 or shortest > longest:
        return None
    reserved = []
    if must_short:
        reserved.append(shortest)
    if must_long and longest != shortest:
        reserved.append(longest)
    elif must_long and not must_short:
        reserved.append(longest)
    if len(reserved) > count:
        return None
    slots = count - len(reserved)
    base = sum(reserved) + slots * shortest
    top = sum(reserved) + slots * longest
    if need < base or need > top:
        return None
    lengths = [shortest] * slots + reserved
    remain = need - base
    for i in range(slots):
        if remain <= 0:
            break
        add = min(remain, longest - shortest)
        lengths[i] += add
        remain -= add
    if remain != 0:
        return None
    return lengths


def _spread_bytes(packets, side, target_bytes, shortest, longest):
    target_bytes = int(target_bytes)
    shortest = int(shortest)
    longest = int(longest)
    free = [
        p
        for p in packets
        if p["side"] == side and not p.get("repeat") and not p.get("source")
    ]
    free_ids = {id(p) for p in free}
    locked_sum = sum(
        int(p["IP length"])
        for p in packets
        if p["side"] == side and id(p) not in free_ids
    )
    need = target_bytes - locked_sum
    outside = [p for p in packets if id(p) not in free_ids]
    have_short = any(int(p["IP length"]) == shortest for p in outside)
    have_long = any(int(p["IP length"]) == longest for p in outside)
    if not free:
        return need == 0 and have_short and have_long
    lengths = _assign_free_lengths(len(free), need, shortest, longest, not have_short, not have_long)
    if lengths is None:
        return False
    for packet, length in zip(free, lengths):
        packet["IP length"] = int(length)
        packet["payload"] = max(0, int(length) - 40)
    return (
        sum(int(p["IP length"]) for p in packets if p["side"] == side) == target_bytes
        and _has_length(packets, shortest)
        and _has_length(packets, longest)
    )


def _restore_side_marks(packets, side, wanted_flags, wanted_windows, wanted_ttls):
    have_flags = 0
    for packet in packets:
        if packet["side"] == side:
            have_flags |= int(packet["flags"])
    missing = wanted_flags & ~have_flags
    if missing:
        for packet in packets:
            if packet["side"] == side and not packet.get("repeat") and not (int(packet["flags"]) & 2):
                packet["flags"] = int(packet["flags"]) | missing
                break
    windows = {int(p["window"]) for p in packets if p["side"] == side}
    for window in wanted_windows:
        if window not in windows:
            for packet in packets:
                if packet["side"] == side and not packet.get("repeat"):
                    packet["window"] = window
                    windows.add(window)
                    break
    ttls = {int(p["TTL"]) for p in packets if p["side"] == side}
    for ttl in wanted_ttls:
        if ttl not in ttls:
            for packet in packets:
                if packet["side"] == side and not packet.get("repeat"):
                    packet["TTL"] = ttl
                    ttls.add(ttl)
                    break


def realize_repeats(packets, side, lengths, shortest, longest, target_bytes):
    out = _copy_packets(packets)
    _assign_seq(out)
    lengths = [int(x) for x in lengths]
    if not lengths:
        return out
    side_pkts = [p for p in sorted(out, key=lambda p: p["us"]) if p["side"] == side]
    distinct = []
    for length in lengths:
        if length not in distinct:
            distinct.append(length)
    spare = len(side_pkts) - (len(lengths) + len(distinct))
    if spare < 0:
        return None
    wanted_flags = 0
    for packet in side_pkts:
        wanted_flags |= int(packet["flags"])
    wanted_windows = {min(int(p["window"]) for p in side_pkts), max(int(p["window"]) for p in side_pkts)}
    wanted_ttls = {min(int(p["TTL"]) for p in side_pkts), max(int(p["TTL"]) for p in side_pkts)}
    times = [int(p["us"]) for p in side_pkts]
    original_us = {id(p): int(p["us"]) for p in side_pkts}
    protected = []
    if side_pkts and (int(side_pkts[0]["flags"]) & 2):
        protected.append(side_pkts[0])
        for packet in side_pkts[1:]:
            if (int(packet["flags"]) & 16) and not (int(packet["flags"]) & 2):
                protected.append(packet)
                break
    protected_ids = {id(p) for p in protected}
    carriers_pool = [p for p in side_pkts if id(p) not in protected_ids]
    if len(carriers_pool) < len(lengths):
        return None
    # Leave enough non-handshake packets to serve as repeats. Handshake packets
    # become sources only when the remaining data packets cannot supply every source.
    source_budget = len(carriers_pool) - len(lengths)
    source_pool = list(carriers_pool[:max(0, source_budget)])
    if len(source_pool) < len(distinct):
        source_pool = source_pool + list(protected)
    source_for = {}
    repeats = []
    used = set()
    grouped = []
    for length in distinct:
        source = None
        for cand in source_pool:
            if id(cand) not in used:
                source = cand
                break
        if source is None:
            return None
        used.add(id(source))
        source["IP length"] = length
        source["payload"] = max(0, length - 40)
        source["source"] = True
        source_for[length] = source
        group = [source]
        for _ in range(lengths.count(length)):
            carrier = None
            for cand in carriers_pool:
                if id(cand) not in used:
                    carrier = cand
                    break
            if carrier is None:
                return None
            used.add(id(carrier))
            carrier["IP length"] = length
            carrier["payload"] = max(0, length - 40)
            carrier["flags"] = int(source["flags"])
            carrier["window"] = int(source["window"])
            carrier["TTL"] = int(source["TTL"])
            carrier["repeat"] = True
            carrier["repeat_source"] = source
            if length == 40:
                carrier["flags"] = 4
            repeats.append(carrier)
            group.append(carrier)
        grouped.append(group)
    ordered = []
    for packet in protected:
        if packet not in ordered:
            ordered.append(packet)
    for group in grouped:
        for packet in group:
            if packet not in ordered:
                ordered.append(packet)
    for packet in side_pkts:
        if packet not in ordered:
            ordered.append(packet)
    # Length-40 repeats stay last so the flow still ends on the original last time.
    # The length-40 source sits immediately before those repeats so nProbe counts the RST pair.
    tail = [p for p in ordered if p.get("repeat") and int(p["IP length"]) == 40]
    if tail:
        sources_40 = []
        for packet in tail:
            source = packet.get("repeat_source")
            if source is None or source not in ordered:
                continue
            if int(source.get("flags", 0)) & 2:
                continue
            if source not in sources_40:
                sources_40.append(source)
        movable = [
            p
            for p in tail
            if not (p.get("repeat_source") and (int(p["repeat_source"].get("flags", 0)) & 2))
        ]
        ordered = [p for p in ordered if p not in movable and p not in sources_40] + sources_40 + movable
    if len(ordered) != len(side_pkts):
        return None
    for packet, us in zip(ordered, times):
        packet["us"] = us
    # A SYN source must repeat before later sequence numbers, and those repeats
    # must stay before the SYN-ACK so the handshake ACK is still the next client packet.
    if side == "client" and ordered and ordered[0].get("source") and (int(ordered[0]["flags"]) & 2):
        syn = ordered[0]
        syn_repeats = [p for p in ordered if p.get("repeat") and p.get("repeat_source") is syn]
        synack = next((p for p in out if p["side"] == "server" and (int(p["flags"]) & 2)), None)
        if syn_repeats and synack is not None:
            room = int(synack["us"]) - int(syn["us"]) - 1
            if room < len(syn_repeats):
                return None
            for offset, packet in enumerate(syn_repeats, start=1):
                packet["us"] = int(syn["us"]) + offset
            ordered = [syn] + syn_repeats + [p for p in ordered if p is not syn and p not in syn_repeats]
            for packet, us in zip(ordered[1 + len(syn_repeats):], times[1 + len(syn_repeats):]):
                packet["us"] = us
    for packet in protected:
        packet["us"] = original_us[id(packet)]
    if not _restore_extremes(out, side, shortest, longest):
        return None
    if not _spread_bytes(out, side, target_bytes, shortest, longest):
        return None
    _restore_side_marks(out, side, wanted_flags, wanted_windows, wanted_ttls)
    for packet in out:
        source = packet.get("repeat_source")
        if not packet.get("repeat") or source is None:
            continue
        packet["flags"] = int(source["flags"])
        packet["window"] = int(source["window"])
        packet["TTL"] = int(source["TTL"])
        if int(packet["IP length"]) == 40:
            packet["flags"] = 4
    _reseq_non_repeats(out)
    if not _gaps_ok(out):
        return None
    if sum(int(p["IP length"]) for p in out if p["side"] == side) != int(target_bytes):
        return None
    return sorted(out, key=lambda p: p["us"])


def _repeat_low(shortest, allow_rst):
    return max(int(shortest), 40 if allow_rst else 41)


def _mod_lengths(coeff, residue, low, high):
    coeff = int(coeff)
    residue = int(residue) % 256
    low = int(low)
    high = int(high)
    found = []
    if coeff <= 0 or low > high:
        return found
    step = 256 // math.gcd(coeff, 256)
    start = None
    for length in range(low, min(high, low + 255) + 1):
        if (coeff * length) % 256 == residue:
            start = length
            break
    if start is None:
        return found
    length = start
    while length <= high:
        found.append(length)
        length += step
    return found


def _repeat_lengths_feasible(lengths, shortest, longest, side_pkts, other_lengths, target_bytes):
    lengths = [int(x) for x in lengths]
    if not lengths:
        return False
    distinct = []
    for length in lengths:
        if length not in distinct:
            distinct.append(length)
    locked = len(lengths) + len(distinct)
    if int(side_pkts) < locked:
        return False
    locked_sum = 0
    for length in distinct:
        locked_sum += length * (lengths.count(length) + 1)
    free = int(side_pkts) - locked
    need = int(target_bytes) - locked_sum
    held = set(int(x) for x in other_lengths) | set(lengths)
    must_short = int(shortest) not in held
    must_long = int(longest) not in held
    if free == 0:
        return need == 0 and not must_short and not must_long
    return _assign_free_lengths(free, need, shortest, longest, must_short, must_long) is not None


def _extreme_needs_free(length, low, allow_rst, other_lengths, target_bytes):
    if int(length) in set(int(x) for x in other_lengths):
        return False
    if int(length) < int(low):
        return True
    if int(length) == 40 and not allow_rst:
        return True
    return 2 * int(length) > int(target_bytes)


def _repeat_choice_possible(count, shortest, longest, allow_rst, side_pkts, other_lengths, target_bytes):
    low = _repeat_low(shortest, allow_rst)
    if longest < low or count <= 0:
        return False
    short_free = _extreme_needs_free(shortest, low, allow_rst, other_lengths, target_bytes)
    long_free = _extreme_needs_free(longest, low, allow_rst, other_lengths, target_bytes)
    for distinct in range(1, count + 1):
        locked = count + distinct
        if side_pkts < locked:
            continue
        free = side_pkts - locked
        need_hi = target_bytes - (count + distinct) * low
        need_lo = target_bytes - (count + distinct) * longest
        if free == 0:
            if need_lo <= 0 <= need_hi and not short_free and not long_free:
                return True
            continue
        reserved = []
        if short_free:
            reserved.append(int(shortest))
        if long_free and (int(longest) != int(shortest) or not short_free):
            reserved.append(int(longest))
        if len(reserved) > free:
            continue
        slots = free - len(reserved)
        base = sum(reserved) + slots * int(shortest)
        top = sum(reserved) + slots * int(longest)
        if need_hi >= base and need_lo <= top:
            return True
    return False


def choose_repeat_lengths(count, icmp, shortest, longest, allow_rst, side_pkts, other_lengths, target_bytes):
    count = int(count)
    if count <= 0:
        return []
    shortest = int(shortest)
    longest = int(longest)
    side_pkts = int(side_pkts)
    target_bytes = int(target_bytes)
    other_lengths = [int(x) for x in other_lengths]
    low = _repeat_low(shortest, allow_rst)
    if longest < low:
        return None
    if not _repeat_choice_possible(count, shortest, longest, allow_rst, side_pkts, other_lengths, target_bytes):
        return None
    target = int(icmp) % 256

    def accept(lengths):
        if any(length < low or length > longest for length in lengths):
            return False
        if any(length == 40 and not allow_rst for length in lengths):
            return False
        if sum(lengths) % 256 != target:
            return False
        return _repeat_lengths_feasible(lengths, shortest, longest, side_pkts, other_lengths, target_bytes)

    for length in range(low, longest + 1):
        cand = [length] * count
        if accept(cand):
            return cand

    if count >= 2:
        for first_count in range(1, count):
            second_count = count - first_count
            for first in range(low, longest + 1):
                residue = (target - first * first_count) % 256
                for second in _mod_lengths(second_count, residue, low, longest):
                    if second == first:
                        continue
                    cand = [first] * first_count + [second] * second_count
                    if accept(cand):
                        return cand

    if count >= 3 and side_pkts >= count + 3:
        free = side_pkts - (count + 3)
        short_free = _extreme_needs_free(shortest, low, allow_rst, other_lengths, target_bytes)
        long_free = _extreme_needs_free(longest, low, allow_rst, other_lengths, target_bytes)
        reserved = []
        if short_free:
            reserved.append(shortest)
        if long_free and (longest != shortest or not short_free):
            reserved.append(longest)
        if len(reserved) <= free:
            slots = free - len(reserved)
            free_base = sum(reserved) + slots * shortest
            free_top = sum(reserved) + slots * longest
            locked_lo = target_bytes - free_top
            locked_hi = target_bytes - free_base
            for c1 in range(1, count - 1):
                for c2 in range(1, count - c1):
                    c3 = count - c1 - c2
                    for first in range(low, longest + 1):
                        base = first * (c1 + 1)
                        second_lo = max(low, math.ceil((locked_lo - base - longest * (c3 + 1)) / (c2 + 1)))
                        second_hi = min(longest, math.floor((locked_hi - base - low * (c3 + 1)) / (c2 + 1)))
                        for second in range(second_lo, second_hi + 1):
                            if second == first:
                                continue
                            residue = (target - first * c1 - second * c2) % 256
                            for third in _mod_lengths(c3, residue, low, longest):
                                if third == first or third == second:
                                    continue
                                locked_sum = base + second * (c2 + 1) + third * (c3 + 1)
                                if locked_sum < locked_lo or locked_sum > locked_hi:
                                    continue
                                cand = [first] * c1 + [second] * c2 + [third] * c3
                                if accept(cand):
                                    return cand
    return None


def park_side_bytes(packets, side, target_bytes, shortest, longest, place_short, place_long):
    out = _copy_packets(packets)
    side_pkts = [p for p in out if p["side"] == side]
    shortest = int(shortest)
    longest = int(longest)
    target_bytes = int(target_bytes)
    if not side_pkts or shortest > longest:
        return None
    reserved = []
    if place_short:
        reserved.append(shortest)
    if place_long and (longest != shortest or not place_short):
        reserved.append(longest)
    if len(reserved) > len(side_pkts):
        return None
    free_n = len(side_pkts) - len(reserved)
    need = target_bytes - sum(reserved)
    if free_n == 0:
        if need != 0:
            return None
        lengths = []
    else:
        lengths = _assign_free_lengths(free_n, need, shortest, longest, False, False)
        if lengths is None:
            return None
    assigned = list(reserved) + list(lengths)
    for packet, length in zip(side_pkts, assigned):
        packet["IP length"] = int(length)
        packet["payload"] = max(0, int(length) - 40)
    server_or_side = [int(p["IP length"]) for p in side_pkts]
    if sum(server_or_side) != target_bytes:
        return None
    if place_short and shortest not in server_or_side:
        return None
    if place_long and longest not in server_or_side:
        return None
    if any(length < shortest or length > longest for length in server_or_side):
        return None
    return out


def compensate_bytes(packets, side, target_bytes, shortest, longest):
    out = _copy_packets(packets)
    current = sum(int(p["IP length"]) for p in out if p["side"] == side)
    delta = int(target_bytes) - current
    if delta == 0:
        return out
    candidates = [
        p
        for p in out
        if p["side"] == side and int(p["IP length"]) > 40 and int(p["flags"]) not in (2, 16, 18)
    ]
    if not candidates:
        return None
    # Prefer a packet that is not the only copy of its sequence number.
    counts = {}
    for p in candidates:
        counts[p.get("seq")] = counts.get(p.get("seq"), 0) + 1
    ordered = [p for p in candidates if counts.get(p.get("seq"), 0) == 1]
    ordered.sort(key=lambda p: -int(p["us"]))
    for p in ordered:
        new_len = int(p["IP length"]) + delta
        if new_len < max(41, int(shortest)) or new_len > int(longest):
            continue
        if new_len < 40 or new_len > 65535:
            continue
        p["IP length"] = new_len
        return sorted(out, key=lambda p: p["us"])
    return None
