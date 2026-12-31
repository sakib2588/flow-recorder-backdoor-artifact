"""Learn N6 rules from the probe recording only. Tuesday rows are not read."""
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from n6lib import choose_rule, latency_prediction, probe_split, retransmission_counts

WORK = HERE / "work"
ROWS = json.load(open(WORK / "np_n6_probes.json"))


def packets_by_port(path):
    data = open(path, "rb").read()
    off = 24
    flows = {}
    while off + 16 <= len(data):
        sec, usec, n, _ = struct.unpack("<IIII", data[off : off + 16])
        raw = data[off + 16 : off + 16 + n]
        off += 16 + n
        if len(raw) < 34 or raw[12:14] != b"\x08\0" or raw[23] != 6:
            continue
        ihl = (raw[14] & 15) * 4
        sport, dport, seq = struct.unpack("!HHI", raw[14 + ihl : 14 + ihl + 8])
        flags = struct.unpack("!H", raw[14 + ihl + 12 : 14 + ihl + 14])[0] & 0x1FF
        ip_len = struct.unpack("!H", raw[16:18])[0]
        doff = (struct.unpack("!H", raw[14 + ihl + 12 : 14 + ihl + 14])[0] >> 12) * 4
        payload = max(0, ip_len - ihl - doff)
        port = sport if dport == 5555 else dport
        side = "client" if dport == 5555 else "server"
        flows.setdefault(port, []).append(
            dict(us=sec * 1000000 + usec, seq=seq, flags=flags, payload=payload, ip_len=ip_len, side=side)
        )
    return flows


def handshake_gaps(packets):
    ordered = sorted(packets, key=lambda p: p["us"])
    syn = next((p for p in ordered if p["side"] == "client" and (p["flags"] & 2) and not (p["flags"] & 16)), None)
    if syn is None:
        return None, None
    synack = next(
        (
            p
            for p in ordered
            if p["us"] >= syn["us"] and p["side"] == "server" and (p["flags"] & 2) and (p["flags"] & 16)
        ),
        None,
    )
    if synack is None:
        return None, None
    ack = next(
        (
            p
            for p in ordered
            if p["us"] >= synack["us"] and p["side"] == "client" and (p["flags"] & 16) and not (p["flags"] & 2)
        ),
        None,
    )
    if ack is None:
        return None, None
    return synack["us"] - syn["us"], ack["us"] - synack["us"]


def client_retx_bytes(packets):
    ordered = sorted(packets, key=lambda p: p["us"])
    nxt = None
    total = 0
    for p in ordered:
        if p["side"] != "client":
            continue
        span = p["payload"] + (1 if p["flags"] & 2 else 0) + (1 if p["flags"] & 1 else 0)
        if span == 0:
            continue
        if nxt is None:
            nxt = (p["seq"] + span) & 0xFFFFFFFF
            continue
        diff = (p["seq"] - nxt) & 0xFFFFFFFF
        if diff > 0x7FFFFFFF:
            total += p["ip_len"]
        else:
            end = (p["seq"] + span) & 0xFFFFFFFF
            adv = (end - nxt) & 0xFFFFFFFF
            if adv < 0x80000000:
                nxt = end
    return total


def features(packets):
    g1, g2 = handshake_gaps(packets)
    behind_in, repeated_in = retransmission_counts(packets, "client")
    behind_out, repeated_out = retransmission_counts(packets, "server")
    return dict(
        g1=g1,
        g2=g2,
        behind_in=behind_in,
        behind_out=behind_out,
        repeated_in=repeated_in,
        repeated_out=repeated_out,
        retx_bytes=client_retx_bytes(packets),
    )


def latency_hypotheses(gap_key):
    hyps = {"zero": lambda row: 0.0}
    for kind in ("full", "half", "trunc", "round3"):
        hyps[kind] = lambda row, kind=kind: latency_prediction(kind, row[gap_key], or_zero=False)
        hyps[kind + "_or_zero"] = lambda row, kind=kind: latency_prediction(kind, row[gap_key], or_zero=True)
    return hyps


def main():
    flows = packets_by_port(WORK / "n6_probes.pcap")
    joined = []
    for row in ROWS:
        ports = {int(float(row["L4_SRC_PORT"])), int(float(row["L4_DST_PORT"]))}
        port = min(p for p in ports if p != 5555)
        item = dict(row)
        item.update(features(flows[port]))
        item["port"] = port
        joined.append(item)
    joined.sort(key=lambda r: r["port"])
    train, held = probe_split(joined)
    rules = {}
    rules["SERVER_NW_LATENCY_MS"] = choose_rule(train, held, "SERVER_NW_LATENCY_MS", latency_hypotheses("g1"))
    rules["CLIENT_NW_LATENCY_MS"] = choose_rule(train, held, "CLIENT_NW_LATENCY_MS", latency_hypotheses("g2"))
    rules["RETRANSMITTED_IN_PKTS"] = choose_rule(
        train,
        held,
        "RETRANSMITTED_IN_PKTS",
        {
            "zero": lambda row: 0.0,
            "behind": lambda row: float(row["behind_in"]),
            "repeated": lambda row: float(row["repeated_in"]),
        },
    )
    rules["RETRANSMITTED_OUT_PKTS"] = choose_rule(
        train,
        held,
        "RETRANSMITTED_OUT_PKTS",
        {
            "zero": lambda row: 0.0,
            "behind": lambda row: float(row["behind_out"]),
            "repeated": lambda row: float(row["repeated_out"]),
        },
    )
    rules["ICMP_TYPE"] = choose_rule(
        train,
        held,
        "ICMP_TYPE",
        {
            "zero": lambda row: 0.0,
            "retx_pkts": lambda row: float(row["RETRANSMITTED_IN_PKTS"]),
            "retx_bytes": lambda row: float(row["retx_bytes"]),
            "ipv4_times_256": lambda row: float(row["ICMP_IPV4_TYPE"]) * 256.0,
            "low_byte_times_256": lambda row: float(row["retx_bytes"] & 0xFF) * 256.0,
        },
    )
    rules["ICMP_IPV4_TYPE"] = choose_rule(
        train,
        held,
        "ICMP_IPV4_TYPE",
        {
            "zero": lambda row: 0.0,
            "retx_pkts": lambda row: float(row["RETRANSMITTED_IN_PKTS"]),
            "low_byte": lambda row: float(row["retx_bytes"] & 0xFF),
            "retx_bytes": lambda row: float(row["retx_bytes"]),
        },
    )
    out = {
        "train": len(train),
        "held": len(held),
        "rules": rules,
        "learned": [k for k, v in rules.items() if v],
    }
    json.dump(out, open(HERE / "n6_rules.json", "w"), indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
