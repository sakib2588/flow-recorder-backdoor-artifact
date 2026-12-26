import json, sys
R = [r for r in map(json.loads, open(sys.argv[1])) if not r["smoke"]]; assert len(R) == 36 and len({(r["seed"], r["dose"], r["rule"]) for r in R}) == 36, len(R)
for d in (820, 2050):
    for t in ("strict", "0.05", "0.1", "0.2", "0.3", "0.5"): print(d, t, " ".join(f"{r['seed']}: {r['added']:+.4f} gate {r['gate']}" for r in R if r["dose"] == d and r["rule"] == t))
p = [r for r in R if r["dose"] == 2050 and r["rule"] == "strict"]; print("VERDICT", "PASS" if all(r["added"] >= .5 and r["gate"] for r in p) else "STOP" if all(r["added"] < .1 for r in p) else "UNCLEAR")
