"""N4 helpers. Frozen matching is auto/r3/infer.same. Frozen files are not edited."""
import math
import pathlib
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "auto" / "r3"))
import infer  # frozen; not edited

TEN = (
    "apply(min(tcpWindowSize),forward)",
    "apply(mean(tcpWindowSize),forward)",
    "apply(max(tcpWindowSize),forward)",
    "apply(stdev(tcpWindowSize),forward)",
    "apply(tcpPshTotalCount,forward)",
    "apply(min(tcpWindowSize),backward)",
    "apply(mean(tcpWindowSize),backward)",
    "apply(max(tcpWindowSize),backward)",
    "apply(stdev(tcpWindowSize),backward)",
    "apply(tcpPshTotalCount,backward)",
)


def learned_columns():
    cols = []
    with open(ROOT / "auto/r3/goflows.txt") as fh:
        for line in fh:
            if " FOUND " in line:
                cols.append(line.split()[0])
    return cols


def _num(v):
    if v is None:
        return None
    if isinstance(v, float) and math.isnan(v):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    if math.isnan(x):
        return None
    return x


def target_row(row, cols):
    missing = [c for c in cols if c not in row]
    if missing:
        raise KeyError(missing[0])
    return {c: _num(row[c]) for c in cols}


def _blank(v):
    if v is None:
        return True
    try:
        return math.isnan(float(v))
    except (TypeError, ValueError):
        return True


def _same(a, b):
    if _blank(a) or _blank(b):
        return _blank(a) and _blank(b)
    return bool(infer.same(np.array([float(b)]), np.array([float(a)]))[0])


def _key_of(row):
    return (
        row["sourceIPAddress"],
        int(float(row["sourceTransportPort"])),
        row["destinationIPAddress"],
        int(float(row["destinationTransportPort"])),
    )


def map_plan_ids(plan, id_to_key, rows):
    by = {}
    for row in rows:
        by.setdefault(_key_of(row), []).append(row)
    out = []
    for item in plan:
        key = id_to_key.get(item["id"])
        hit = []
        if key:
            hit = by.get(key) or by.get((key[2], key[3], key[0], key[1]), [])
        out.append({"id": item["id"], "orig": hit[0] if len(hit) == 1 else None, "n_orig": len(hit)})
    return out


def score_row(want, got, cols):
    if got is None:
        return {"built": False, "match48": False, "misses": list(cols)}
    misses = [c for c in cols if not _same(want.get(c), got.get(c))]
    return {"built": True, "match48": not misses, "misses": misses}
