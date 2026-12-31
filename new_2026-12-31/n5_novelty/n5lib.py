"""N5 helpers. Frozen matching is auto/r3/infer.same. Frozen files are not edited."""
import math
import pathlib
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "auto" / "r3"))
import infer  # frozen; not edited

PASS_MARK = 2970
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
        return 0.0
    gap_us = int(gap_us)
    if kind == "zero":
        return 0.0
    if kind == "full":
        return gap_us / 1000.0
    if kind == "half":
        return gap_us / 2000.0
    if kind == "trunc":
        return (gap_us // 2) / 1000.0
    if kind == "floor3":
        return int(gap_us / 2000.0 * 1000) / 1000.0
    if kind == "round3":
        return round(gap_us / 2000.0, 3)
    raise KeyError(kind)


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
