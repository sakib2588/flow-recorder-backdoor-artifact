"""n1_rescore.py goflows|nprobe : second scoring of PLAN_N1.md arm B, written AFTER the first go-flows score.
n1.py compared standard deviations at a relative 1e-9, stricter than the frozen rule. Here every requested column is
judged by the frozen r3/infer.same (listed in auto/FREEZE_1.md5); the trigger columns must be exactly equal.
The pass mark, the captures and the recorder outputs are unchanged."""
import sys, csv, json, pathlib, collections
import numpy as np

H = pathlib.Path(__file__).resolve().parent
REC = sys.argv[1]
sys.path.insert(0, str(H.parent / "auto/r3"))
from infer import same

TRIGGERS = ("T1", "T2a", "T2b") if REC == "goflows" else ("T2a", "T2b")
STATS = {"T1": ("min", "mean", "max"), "T2a": ("max",), "T2b": ("max", "min")}
NP = {"T2a": ("MAX_TTL",), "T2b": ("MAX_TTL", "MIN_TTL")}


def number(x):
    if x in ("", None, "nan", "NaN"):
        return None
    try:
        v = float(x)
    except ValueError:
        return x
    return None if v != v else v


plan = json.load(open(H / f"{REC}_plan.json"))
ports = ("sourceTransportPort", "destinationTransportPort") if REC == "goflows" else ("L4_SRC_PORT", "L4_DST_PORT")
for t in TRIGGERS:
    back = collections.defaultdict(list)
    if REC == "goflows":
        for r in csv.DictReader(open(H / f"goflows_{t}.out.csv")):
            back[max(int(float(r[ports[0]])), int(float(r[ports[1]])))].append(r)
    else:
        for r in json.load(open(H / f"np_{t}.json")):
            back[max(int(r[ports[0]]), int(r[ports[1]]))].append(r)
    trig = [f"apply({s}(ipTTL),forward)" for s in STATS[t]] if REC == "goflows" else list(NP[t])
    mine = [p for p in plan if p["trigger"] == t]
    good, exact_trigger, miss = 0, 0, collections.Counter()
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
            elif c in trig:
                ok = v == w
            else:
                ok = bool(same(np.array([w]), np.array([v]))[0])
            if not ok:
                bad.append(c)
        exact_trigger += not set(bad) & set(trig)
        good += not bad
        miss.update(bad)
    n = max(len(mine), 1)
    print(REC, t, "replayed", len(mine), "| trigger columns exact", exact_trigger, "| as requested", good, f"= {good / n:.4f}",
          "| mark 0.99", "met" if good / n >= 0.99 else "MISSED", "| misses", dict(miss.most_common(6)))
