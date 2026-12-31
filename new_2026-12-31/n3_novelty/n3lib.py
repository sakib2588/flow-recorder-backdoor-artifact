"""N3 comparison and published-edit helpers. Frozen matching is auto/r3/infer.same."""
import math
import pathlib
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "auto" / "r3"))
import infer  # frozen; not edited

IDENT = {
    "nprobe": {
        "IPV4_SRC_ADDR",
        "IPV4_DST_ADDR",
        "L4_SRC_PORT",
        "L4_DST_PORT",
        "PROTOCOL",
    },
    "goflows": {
        "sourceIPAddress",
        "destinationIPAddress",
        "sourceTransportPort",
        "destinationTransportPort",
        "protocolIdentifier",
    },
    "ipfixprobe": set(),
}

PRIMARY_IPFIX = (
    "pkts_fwd pkts_rev bytes_fwd bytes_rev flags_fwd flags_rev start_ms end_ms "
    "sttl dttl sflg dflg stcpw dtcpw stcpo dtcpo stcpm dtcpm tcpsynsize"
).split()


def histogram_columns(names):
    return [n for n in names if n.startswith("sphist") or n.startswith("dphist")]


def compared_columns(rec, names):
    skip = IDENT[rec]
    out = []
    for n in names:
        if n in skip:
            continue
        if rec == "ipfixprobe" and n not in PRIMARY_IPFIX:
            continue
        out.append(n)
    return out


def _num(v):
    if v is None:
        return math.nan
    try:
        x = float(v)
    except (TypeError, ValueError):
        return math.nan
    return x


def row_matches(want, got, cols):
    if got is None:
        return False
    for c in cols:
        a, b = _num(want.get(c)), _num(got.get(c))
        if math.isnan(a) or math.isnan(b):
            if not (math.isnan(a) and math.isnan(b)):
                return False
            continue
        if not bool(infer.same(np.array([b]), np.array([a]))[0]):
            return False
    return True


def split_goflows(packets, idle_s=300, active_s=1800):
    """Split TCP packets the way go-flows does: bidirectional key, idle/active timeout, RST and FIN expiry.

    Each packet needs t_ns, src, sport, dst, dport, flags. Returned flows keep packet order.
    Forward side is labeled client, reverse side server, matching the published-edit helpers.
    flowStartMilliseconds truncates nanoseconds, as the go-flows CSV exporter does.
    """
    idle_ns = int(idle_s * 1_000_000_000)
    active_ns = int(active_s * 1_000_000_000)
    live = {}
    done = []

    def key_of(p):
        a = (p["src"], p["sport"])
        b = (p["dst"], p["dport"])
        return (a, b) if a <= b else (b, a)

    def finish(flow):
        done.append(flow)

    for p in packets:
        k = key_of(p)
        flow = live.get(k)
        if flow is not None and p["t_ns"] > flow["next"]:
            finish(flow)
            del live[k]
            flow = None
        if flow is None:
            start_ms = p["t_ns"] // 1_000_000
            flow = {
                "id": f"{start_ms}|{p['src']}|{p['sport']}|{p['dst']}|{p['dport']}",
                "src": p["src"],
                "sport": p["sport"],
                "packets": [],
                "srcFIN": False,
                "dstFIN": False,
                "srcACK": False,
                "dstACK": False,
                "active_at": p["t_ns"] + active_ns,
                "idle_at": p["t_ns"] + idle_ns,
                "next": min(p["t_ns"] + active_ns, p["t_ns"] + idle_ns),
            }
            live[k] = flow
        forward = p["src"] == flow["src"] and p["sport"] == flow["sport"]
        rec = dict(p)
        rec["side"] = "client" if forward else "server"
        flow["packets"].append(rec)
        flow["idle_at"] = p["t_ns"] + idle_ns
        flow["next"] = min(flow["active_at"], flow["idle_at"])
        flags = p["flags"]
        if flags & 0x04:
            finish(flow)
            del live[k]
            continue
        if forward:
            if flags & 0x01:
                flow["srcFIN"] = True
            if flow["dstFIN"] and flags & 0x10:
                flow["dstACK"] = True
        else:
            if flags & 0x01:
                flow["dstFIN"] = True
            if flow["srcFIN"] and flags & 0x10:
                flow["srcACK"] = True
        if flow["srcFIN"] and flow["srcACK"] and flow["dstFIN"] and flow["dstACK"]:
            finish(flow)
            del live[k]
    for flow in live.values():
        finish(flow)
    return done


def recover_nprobe(orig, packets):
    """Packets of one nProbe row: original 5-tuple, both directions, truncated millisecond window.

    nProbe FLOW_START_MILLISECONDS is an integer millisecond. A packet whose microseconds fall
    inside that millisecond belongs to the row. Client is the original nProbe source.
    """
    src = orig["IPV4_SRC_ADDR"]
    sport = int(float(orig["L4_SRC_PORT"]))
    dst = orig["IPV4_DST_ADDR"]
    dport = int(float(orig["L4_DST_PORT"]))
    start = int(float(orig["FLOW_START_MILLISECONDS"]))
    end = int(float(orig["FLOW_END_MILLISECONDS"]))
    out = []
    for p in packets:
        a = (p["src"], int(p["sport"]))
        b = (p["dst"], int(p["dport"]))
        if {a, b} != {(src, sport), (dst, dport)}:
            continue
        ms = int(p["t_us"]) // 1000
        if ms < start or ms > end:
            continue
        rec = dict(p)
        rec["side"] = "client" if a == (src, sport) else "server"
        out.append(rec)
    return out


def apply_published_edit(trigger, packets, recorded):
    out = [dict(p) for p in packets]
    client = [i for i, p in enumerate(out) if p["side"] == "client"]
    if trigger == "T1":
        if not client:
            return out, "cannot_apply"
        m = int(round(float(recorded["mean"])))
        out[client[0]]["ttl"] = m + 1 if m < 128 else m - 1
        return out, "applied"
    if trigger == "T2a":
        mx = float(recorded["max"])
        hit = next((i for i in client if float(out[i]["ttl"]) == mx), None)
        if hit is None:
            return out, "cannot_apply"
        out[hit]["ttl"] = 66
        return out, "applied"
    if trigger == "T2b":
        mx = float(recorded["max"])
        mn = float(recorded["min"])
        hit_max = next((i for i in client if float(out[i]["ttl"]) == mx), None)
        hit_min = next((i for i in client if float(out[i]["ttl"]) == mn), None)
        if hit_max is None or hit_min is None:
            return out, "cannot_apply"
        if hit_max == hit_min:
            out[hit_max]["ttl"] = 61
            return out, "both"
        out[hit_max]["ttl"] = 66
        out[hit_min]["ttl"] = 61
        return out, "applied"
    raise ValueError(trigger)
