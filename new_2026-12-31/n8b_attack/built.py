"""Record every packet list the solver returned as BUILT in attacks A to D and compare all 48 cells."""
import sys, runpy, json, collections, multiprocessing as mp
from common import *
import ask
GOT = []
def many(rows):
    with mp.get_context("fork").Pool(2) as p: O = p.map(ask.one, rows, chunksize=4)
    GOT.append((rows, O)); return O
ask.many = many
res = {}
for name, argv in (("A", ["fuzz.py", "600", "1"]), ("B", ["near.py", "3000", "1"]), ("C", ["edges.py", "2000", "3"]), ("D", ["hard.py"])):
    GOT.clear(); sys.argv = argv; runpy.run_path(str(H / argv[0]), run_name="__main__")
    rows, O = GOT[0]; conns, late = {}, set()
    for i, o in enumerate(O):
        if o[0] != "BUILT": continue
        seq = [1000, 5000]; L = []
        for p in o[2]:
            s = 0 if p["side"] == "client" else 1
            L.append(dict(side=s, us=int(p["us"]), ttl=p["TTL"], len=p["IP length"], win=p["window"], tos=p.get("TOS byte", 0), flags=p["flags"], seq=seq[s], ack=seq[1 - s] if p["flags"] & 16 else 0))
            seq[s] += p["IP length"] - 40 + bool(p["flags"] & 1) + bool(p["flags"] & 2)
        conns[i] = L
        if o[2][0].get("near_limit"): late.add(i)
    got = rows_of(conns, "built_" + name)
    miss = []
    for i in conns:
        R = got.get(i, [])
        bad = [c for c in ask.COLS if len(R) != 1 or not same(num(R[0][c]), rows[i][c])]
        if bad: miss.append(dict(i=i, records=len(R), near_limit=i in late, cells=bad[:12] if len(R) == 1 else [], row=rows[i], packets=conns[i]))
    res[name] = dict(built=len(conns), write_the_row=len(conns) - len(miss), split=sum(m["records"] != 1 for m in miss), one_record_wrong_cells=sum(m["records"] == 1 for m in miss),
                     past_a_learned_limit=len(late), misses_past_a_limit=sum(m["near_limit"] for m in miss), cells=collections.Counter(c for m in miss for c in m["cells"]).most_common(10))
    json.dump(miss[:100], open(H / f"work/built_{name}_miss.json", "w")); print("REPLAY", name, json.dumps(res[name]), flush=True)
    json.dump(res, open(H / "built.json", "w"), indent=1)
