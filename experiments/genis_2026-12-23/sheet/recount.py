"""Exploratory, after the verdict: the same stored counts, divided by the records that hold an edited flow instead of the edited flows. Bars unchanged (0.90, 0.05). The locked verdict stays NO."""
import json, pathlib
H = pathlib.Path(__file__).resolve().parents[1]; N = dict(ssh="bruteforce-ssh", slowloris="dos-slowloris", smb="bruteforce-smb", hulk="dos-hulk"); G = dict(nprobe="8.0", goflows=None, nfstream="60.0", argus="5.0")
word = lambda s: "REACHES" if s >= .9 else "NO" if s <= .05 else "PARTLY"
skip = {("goflows", "delay 1 ms@last"), ("nprobe", "push flag@2"), ("nprobe", "push flag@last"), ("argus", "delay 1 ms@last")}
main = {(r, e) for r in G for e in ("ttl@1", "ttl@2", "window@1", "cwr flag@2")}
U = {r: json.load(open(H / f"unsw/{r}.json")) for r in G}; out = {}
def share(d, e, j): c, n = d[e]; return c / max(n - round(j * n / d["ttl@1"][1]), 1)
ju = json.load(open(H / "sheet/joins_unsw.json"))["joined"]
for c, folder in N.items():
    J = json.load(open(H / f"sheet/joins_{c}.json"))["joined"]; a = b = 0; L = []
    for r, g in G.items():
        d = json.load(open(H / f"out/{folder}/{r}.json"))
        for e in [k for k, v in d.items() if isinstance(v, list) and "@" in k]:
            if (r, e) in skip: continue
            u = word(U[r][e][0] / U[r][e][1]); old = d[e][0] / d[e][1]; new = share(d, e, J[g] if g else 0); a += word(old) == u; b += word(new) == u
            if word(new) != u or word(old) != u: L.append((r, e, u, round(old, 3), word(old), round(new, 3), word(new), "MAIN" if (r, e) in main else ""))
    out[c] = dict(per_flow=a, per_record=b, cells=L); print(f"{c}: same word per flow {a} of 80, per record {b} of 80"); [print("    ", *x) for x in L]
print("main cells that change, per flow", sum(x[2] != x[4] and x[7] == "MAIN" for o in out.values() for x in o["cells"]), "per record", sum(x[2] != x[6] and x[7] == "MAIN" for o in out.values() for x in o["cells"]))
json.dump(out, open(H / "sheet/recount.json", "w"), indent=1)
