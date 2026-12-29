"""np_build_t3b.py MODE [NMAX] : per-id packet build with handshake timing set so nProbe reproduces each
flow's ORIGINAL CLIENT_NW_LATENCY_MS / SERVER_NW_LATENCY_MS (calibration: latency_ms = gap_us/2000).
MODE=trig : override the five T3 trigger columns.  MODE=ctrl : keep original values (no trigger) -- the control.
Writes recbuild2/<MODE>_b<k>_nprobe.pcap and recbuild2/<MODE>_plan.json (port -> pool idx).
No value is typed into a recorded row; only packet timing is adjusted. Reports rows whose latency cannot be set."""
import sys, json, struct, pathlib, numpy as np
Q = pathlib.Path(__file__).resolve().parent
R3 = Q.parents[1] / "repair3"
MODE = sys.argv[1]; assert MODE in ("trig", "ctrl")
NMAX = int(sys.argv[2]) if len(sys.argv) > 2 else None
sys.path[:0] = [str(R3), str(Q)]
sys.argv = ["bridge4.py", "nprobe", "0", "x"]
import bridge4 as b, gsolve, probe3
import train_r3 as E
TRIG = {"MIN_TTL": 64.0, "MAX_TTL": 64.0, "TCP_WIN_MIN_IN": 65535.0, "TCP_WIN_MAX_IN": 65535.0, "SRC_TOS": 0.0}
BATCH = 500
OUT = Q / "recbuild2"; OUT.mkdir(exist_ok=True)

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
atk_t = set(i for i in pool_t if labels[i] != "benign")
ids.sort(key=lambda i: (0 if i in atk_t else 1, i))
if NMAX: ids = ids[:NMAX]

def fix_flow(pkts, sv_lat_ms, cl_lat_ms, client_tgt, server_tgt):
    """nProbe only records the aggregate OR of flags per side, so reassign flags to form a genuine
    SYN / SYN-ACK / ACK handshake at the flow start (OR per side preserved), then set the handshake
    gaps so recorded latency = gap_us/2000 matches the original. Other packets' times are untouched.
    returns (ok, reason). Fails if the target flags lack a handshake or the gaps do not fit."""
    ct, st = int(round(client_tgt)), int(round(server_tgt))
    if not (ct & 2): return False, "client flags have no SYN"
    if not ((st & 2) and (st & 16)): return False, "server flags lack SYN+ACK"
    order = sorted(pkts, key=lambda p: p["us"])
    cli = [p for p in order if p["side"] == "client"]
    srv = [p for p in order if p["side"] == "server"]
    if len(cli) < 2 or len(srv) < 1: return False, "too few packets for handshake"
    if order[0] is not cli[0]: return False, "flow does not start with a client packet"
    for p in order: p["flags"] = 0
    cli[0]["flags"] = 2            # SYN
    srv[0]["flags"] = 18           # SYN+ACK
    cli[1]["flags"] |= 16          # ACK (may also receive the OR below if cli[1] is cli[-1])
    cli[-1]["flags"] |= ct         # carry the full client OR on the last client packet
    srv[-1]["flags"] |= st         # carry the full server OR on the last server packet
    cli[0]["flags"] = 2            # keep the SYN packet a clean SYN even if cli[0]==cli[-1] (len>=2 so it isn't)
    t0 = cli[0]["us"]; g1 = int(round(sv_lat_ms * 2000)); g2 = int(round(cl_lat_ms * 2000))
    t_sa, t_ack = t0 + g1, t0 + g1 + g2
    nxt = [p["us"] for p in order if p not in (cli[0], srv[0], cli[1])]
    room = min(nxt) if nxt else None
    if room is not None and t_ack >= room: return False, "handshake gaps exceed room before next packet"
    srv[0]["us"] = t_sa; cli[1]["us"] = t_ack
    return True, "ok"

built = skip_big = skip_fail = skip_lat = 0
F, plan, latfail = [], {}, {}
for i in ids:
    O = raw_by_idx[i]
    if O["IN_PKTS"] + O["OUT_PKTS"] > 200: skip_big += 1; continue
    r = {c: (None if O[c] != O[c] else O[c]) for c in b.rules if c in O}
    if MODE == "trig":
        for k, v in TRIG.items():
            if k in r: r[k] = v
    a = gsolve.solve({c: b.rules[c] for c in r}, b.BL, b.E2, r, max_packets=200, max_steps=20000, ranges=b.RG, limits=b.LIM)
    if a["status"] != "BUILT": skip_fail += 1; continue
    pk = a["packets"]
    ok, why = fix_flow(pk, float(O["SERVER_NW_LATENCY_MS"]), float(O["CLIENT_NW_LATENCY_MS"]), O["CLIENT_TCP_FLAGS"], O["SERVER_TCP_FLAGS"])
    if not ok: skip_lat += 1; latfail[str(i)] = why; continue
    port = 10000 + built; seq = [1000, 5000]; addr = ("10.1.0.1", "10.2.0.1", port, 5555)
    # seq numbers must follow time order so retimed handshake stays coherent
    for j, q in enumerate(sorted(pk, key=lambda x: x["us"])):
        s = int(q["side"] == "server"); f = q["flags"]
        p = dict(seq=seq[s], ack=seq[1 - s] if f & 16 else 0, fl=f, win=q["window"], pay=q["IP length"] - 40, tos=q["TOS byte"], id=j + 1, ttl=q["TTL"])
        seq[s] += p["pay"] + bool(f & 3)
        fr = probe3.frame(p, *(addr if not s else (addr[1], addr[0], addr[3], addr[2])))
        F.append((built // BATCH, q["us"], built, j, fr))
    plan[str(port)] = i; built += 1

nb = (built + BATCH - 1) // BATCH
for bk in range(nb):
    rows = sorted((u, k, j, fr) for (bb, u, k, j, fr) in F if bb == bk)
    with open(OUT / f"{MODE}_b{bk}_nprobe.pcap", "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for u, k, j, fr in rows:
            w.write(struct.pack("<IIII", u // 10**6, u % 10**6, len(fr), len(fr)) + fr)
json.dump({"plan": plan, "batches": nb, "cols": cols, "latfail": latfail}, open(OUT / f"{MODE}_plan.json", "w"))
print(MODE, "candidates", len(ids), "built", built, "skip_big", skip_big, "skip_fail", skip_fail, "skip_lat", skip_lat, "batches", nb, "packets", len(F))
