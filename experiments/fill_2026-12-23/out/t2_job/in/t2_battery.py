"""Part A and B of RULES_FILL: the 21 edits and the made-up capture through tranalyzer2. usage: t2_battery.py T2DIR BATTERYDIR KNOWN.pcap TRUTH.json OUTDIR"""
import collections, json, pathlib, sys
import t2_tables as t
t2, bat, known, truth, out = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], json.load(open(sys.argv[4])), pathlib.Path(sys.argv[5]); out.mkdir(parents=True, exist_ok=True); C = collections.Counter
rows = lambda p: [tuple(r) for r in t.record(t2, p, None)]
# A
info = json.load(open(bat / "edits.json")); p0 = rows(bat / "plain.pcap"); t0 = C(p0); again = sum((C(rows(bat / "plain.pcap")) - t0).values()); assert again == 0, ("the unedited capture does not repeat", again)
res = {"recorder": "tranalyzer2", "no edit, recorded again": again, "rows": len(p0)}; fields = {}
key = lambda r: r[2:7]; base = collections.defaultdict(list)
for r in p0: base[key(r)].append(r)
for e, n in info["edited"].items():
    q = rows(bat / f"{e}.pcap"); ch = sum((C(q) - t0).values()); res[e] = [ch, n]; c = C(); now = collections.defaultdict(list)
    for r in q: now[key(r)].append(r)
    for k in now:
        if len(now[k]) == len(base[k]):
            for a, b in zip(sorted(base[k]), sorted(now[k])): c.update(t.FIELDS[j] for j in range(len(a)) if a[j] != b[j])
    fields[e] = dict(c.most_common()); print(f"{e:16s} records changed {ch:6d} for {n} edited flows, rows {len(q)}", list(fields[e].items())[:6], flush=True)
json.dump(res, open(out / "tranalyzer2.json", "w"), indent=1); json.dump(fields, open(out / "tranalyzer2_fields.json", "w"), indent=1)
# B
F = t.FIELDS; D = {}
for i in (1, 2):
    g = collections.defaultdict(list); q = rows(known); json.dump([dict(zip(F, r)) for r in q], open(out / f"known_t2.{i}.json", "w"))
    for r in q:
        r = dict(zip(F, r)); s, d = (int(r[k]) if r[k].isdigit() else -1 for k in ("sport", "dport")); back = s < 20000; r["_back"] = back; g[d if back else s].append(r)
    D[i] = g; print("made-up capture, recording", i, "rows", len(q), "of", len(truth), "flows")
cl = lambda f: [p for p in f["packets"] if p[1] == "c"]
P = [("B1 TTL minimum and maximum use all client packets", "AB", lambda f: (float(min(p[2] for p in cl(f))), float(max(p[2] for p in cl(f)))), lambda r: (float(r["A_ipMinTTL"]), float(r["A_ipMaxTTL"]))),
     ("B2 largest window uses all client packets", "A", lambda f: float(max(p[3] for p in cl(f))), lambda r: float(r["A_tcpMaxWinSz"])), ("B3 smallest window uses all client packets", "A", lambda f: float(min(p[3] for p in cl(f))), lambda r: float(r["A_tcpMinWinSz"]))]
with open(out / "VERDICT_B.txt", "w") as h:
    for name, ks, want, got in P:
        by = collections.defaultdict(list)
        for i in (1, 2):
            for f in truth:
                if f["kind"][0] in ks: r = D[i].get(f["port"], []); by[f["kind"]].append((want(f), got(r[0]) if len(r) == 1 and not r[0]["_back"] else None, len(r)))
        kind = {k: "MISSING" if any(x[1] is None for x in v) else "FLAKY" if len({x[1] for x in v}) > 1 else "AS SAID" if v[0][1] == v[0][0] else "OTHER" for k, v in by.items()}; c = C(kind.values())
        w = "WRONG" if c["OTHER"] else "MISSING" if c["MISSING"] else "FLAKY" if c["FLAKY"] else "RIGHT"; s = f"{name}: {w} kinds {dict(c)}"; print(s); h.write(s + "\n")
        for k in [k for k in kind if kind[k] != "AS SAID"][:12]: s = f"   {k}: said {by[k][0][0]}, seen {by[k][0][1]}, records {by[k][0][2]}, client TTL/window {[(p[2], p[3]) for f in truth if f['kind'] == k and not f['copy'] for p in cl(f)]}"; print(s); h.write(s + "\n")
print("T2_DONE")
