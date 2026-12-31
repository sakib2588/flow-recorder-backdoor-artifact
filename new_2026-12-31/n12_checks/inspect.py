"""Follow up N12's odd verdicts: try many packet orders for the 'impossible but my search found packets' rows; replay the 'built, not written' rows."""
import json, random, sys, pathlib, collections
P = pathlib.Path(__file__).resolve().parent / "pc"; sys.path.insert(0, str(P))
from common import *
import mysearch12 as ms
import ask
from n12 import convert
O = json.load(open(P.parent / "n12_odd.json")); COLS = ask.COLS
def diff(rec, row): return [c for c in COLS if not same(num(rec[c]), row[c])]
wit, own = {}, {}
for o in O:
    if o["solver"] == "IMPOSSIBLE" and o["mine"] == "FEASIBLE":
        for s in range(100):
            st, info = ms.decide(o["row"], random.Random(1000 + s))
            if st == "FEASIBLE": k = len(wit); wit[k] = convert(info); own[k] = o["i"]
got = rows_of(wit, "inspect_mine")
best = {}
for k, i in own.items():
    row = next(o["row"] for o in O if o["i"] == i); R = got.get(k, [])
    d = ("split into %d" % len(R),) if len(R) != 1 else tuple(diff(R[0], row))
    score = (len(R) != 1, len(d))
    if i not in best or score < best[i][0]: best[i] = (score, d, k)
written = [i for i, b in best.items() if not b[0][0] and b[0][1] == 0]
print("impossible-but-found rows", len(best), "written after trying orders", len(written))
print("least-wrong record, cells still differing:", collections.Counter(b[1] for b in best.values()).most_common(8))
B = [o for o in O if o["solver"] == "BUILT"]; conns = {}
for j, o in enumerate(B):
    a = ask.one(o["row"]); conns[j] = convert(a[2])
    print("built row", o["i"], o["kind"], a[0], "near_limit", bool(a[2] and a[2][0].get("near_limit")), "max flow gap s", max((y["us"] - x["us"]) for x, y in zip(conns[j], conns[j][1:])) / 1e6, "span s", (conns[j][-1]["us"] - conns[j][0]["us"]) / 1e6)
got = rows_of(conns, "inspect_built")
for j, o in enumerate(B):
    R = got.get(j, []); print("replay", o["i"], "records", len(R), "differs", diff(R[0], o["row"])[:6] if len(R) == 1 else "-")
json.dump(dict(rows=len(best), written=len(written), wrong_no_rows=written), open(P.parent / "inspect.json", "w"))
