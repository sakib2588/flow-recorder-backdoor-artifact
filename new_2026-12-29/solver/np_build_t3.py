"""np_build_t3.py [NMAX] : per-id packet build for the recorded-row experiment.
For every pool id (poison + test) from train_r3.load_nprobe(), take its real nProbe orig row,
override the five realizability-trigger columns (MIN_TTL=MAX_TTL=64, TCP_WIN_MIN_IN=TCP_WIN_MAX_IN=65535,
SRC_TOS=0), solve packets with the frozen gsolve solver (same one bridge4/trig_build use), and write
pcap batches the PC nProbe can read. Writes recbuild/trig3_b<k>_nprobe.pcap and recbuild/t3_plan.json
(port -> pool idx). Nothing is trained here. If NMAX given, only build the first NMAX ids (pilot)."""
import sys, json, struct, pathlib, numpy as np
Q = pathlib.Path(__file__).resolve().parent
R3 = Q.parents[1] / "repair3"
NMAX = int(sys.argv[1]) if len(sys.argv) > 1 else None
sys.path[:0] = [str(R3), str(Q)]
sys.argv = ["bridge4.py", "nprobe", "0", "x"]
import bridge4 as b, gsolve, probe3
import train_r3 as E

TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}
BATCH = 500
OUT = Q / "recbuild"; OUT.mkdir(exist_ok=True)

# --- pool ids and their raw orig nProbe rows ---
X, labels, sides, cols, tn, minc, maxc, trigs, arms, pool_p, pool_t, raw_p = E.load_nprobe()
need = list(pool_p) + [i for i in pool_t if i not in set(pool_p)]
vec2idx = {tuple(np.round(X[i], 6)): i for i in need}
meta = json.loads((R3 / "np_meta.json").read_text())
raw_by_idx, seen = {}, set()
for e in json.loads((R3 / "np_arms.json").read_text()):
    if e["id"] in seen or e["id"] not in meta: continue
    if any(e.get(a) is None for a in ("orig", "a", "c", "d")): continue
    v = tuple(np.round(np.array(E.row_vec(e["orig"], cols, True), float), 6))
    i = vec2idx.get(v)
    if i is not None and i not in raw_by_idx:
        raw_by_idx[i] = e["orig"]; seen.add(e["id"])

ids = [i for i in need if i in raw_by_idx]
# order: pool_t_atk first (critical for the success test), then the rest, so a pilot NMAX covers test ids
atk_t = set(i for i in pool_t if labels[i] != "benign")
ids.sort(key=lambda i: (0 if i in atk_t else 1, i))
if NMAX: ids = ids[:NMAX]

built, skip_big, skip_fail, F, plan = 0, 0, 0, [], {}
for i in ids:
    O = raw_by_idx[i]
    if O["IN_PKTS"] + O["OUT_PKTS"] > 200:
        skip_big += 1; continue
    r = {c: (None if O[c] != O[c] else O[c]) for c in b.rules if c in O}
    for k, v in TRIG.items():
        if k in r: r[k] = v
    a = gsolve.solve({c: b.rules[c] for c in r}, b.BL, b.E2, r, max_packets=200, max_steps=20000, ranges=b.RG, limits=b.LIM)
    if a["status"] != "BUILT":
        skip_fail += 1; continue
    port = 10000 + built; seq = [1000, 5000]; addr = ("10.1.0.1", "10.2.0.1", port, 5555)
    for j, q in enumerate(a["packets"]):
        s = int(q["side"] == "server"); f = q["flags"]
        p = dict(seq=seq[s], ack=seq[1 - s] if f & 16 else 0, fl=f, win=q["window"], pay=q["IP length"] - 40, tos=q["TOS byte"], id=j + 1, ttl=q["TTL"])
        seq[s] += p["pay"] + bool(f & 3)
        fr = probe3.frame(p, *(addr if not s else (addr[1], addr[0], addr[3], addr[2])))
        F.append((built // BATCH, q["us"], built, j, fr))
    plan[str(port)] = i; built += 1

# write one pcap per batch
nb = (built + BATCH - 1) // BATCH
for bk in range(nb):
    rows = sorted((u, k, j, fr) for (bb, u, k, j, fr) in F if bb == bk)
    with open(OUT / f"trig3_b{bk}_nprobe.pcap", "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for u, k, j, fr in rows:
            w.write(struct.pack("<IIII", u // 10**6, u % 10**6, len(fr), len(fr)) + fr)
json.dump({"plan": plan, "batches": nb, "cols": cols}, open(OUT / "t3_plan.json", "w"))
print("candidates", len(ids), "built", built, "skip_big", skip_big, "skip_fail", skip_fail, "batches", nb, "packets", len(F))
