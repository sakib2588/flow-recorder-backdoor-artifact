"""Hoyheim et al. (2026) TTL trigger on real packets: record CIC-IDS-2017 again with nProbe (default template) after editing attacker packets whose recorded TTL is 62.
Versions: a1 = packet 1 gets TTL 66; a2 = packet 2 gets TTL 66; a12 = packet 1 gets 66 and packet 2 gets 61. Only flows started by the attacker address with 2 or more packets.
The source captures are only read. Checksums kept right (pcapedit._set_ttl). Output: one npz per day and version, then hoy_cic.npz aligned row by row with cic_nprobe.npz.
usage: hoy_record.py REPO PCAPDIR LABELS.zip WORKDIR OUTDIR"""
import mmap, os, pathlib, shutil, sys, time, numpy as np
repo, pcaps, zp, work, out = [pathlib.Path(a) for a in sys.argv[1:6]]; sys.path.insert(0, str(repo / "novelty/recorded"))
import recorder, pcapedit as pe, data as dmod
from record_all import save as save_table
ns = {}; exec(open(repo / "novelty/recorded/cic_build.py").read().split("\ncic, zp, out =")[0], ns)
CSV, ATT, index, label, canon = ns["CSV"], ns["ATT"], ns["index"], ns["label"], ns["canon"]; TT = ["MIN_TTL", "MAX_TTL"]; V = {"a1": (66, None), "a2": (None, 66), "a12": (66, 61)}
say = lambda *a: print(time.strftime("%I:%M:%S %p"), *a, flush=True); out.mkdir(parents=True, exist_ok=True); s = lambda v: [str(int(float(u))) for u in v]

def record_day(day):
    goal = {v: out / f"{day}.{v}.npz" for v in V}
    if all(g.exists() for g in goal.values()): say(day, "already recorded"); return
    cap = pcaps / f"{day}.pcap"; w = work / f"w_{day}"; shutil.rmtree(w, ignore_errors=True); w.mkdir(parents=True); assert shutil.disk_usage(w).free > cap.stat().st_size + 15e9, "not enough disk"
    try:
        c = w / "copy.pcap"; shutil.copyfile(cap, c); sent = {}
        for p, f, _ in pe.walk(c):
            if f.src == ATT and p.src == f.src and p.sport == f.sport: x = sent.setdefault(id(f), (f, []))[1]; x.append((p.t, p.ip, p.ttl)); x.sort(); del x[2:]
        flows = [x for _, x in sent.values() if len(x) == 2 and x[0][2] == 62 and x[1][2] == 62]; say(day, "attacker flows", len(sent), "with two packets at TTL 62", len(flows)); del sent
        for v, new in V.items():
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for x in flows:
                    for (_, ip, old), n in zip(x, new): pe._set_ttl(m, ip, n if n else old)
            if not goal[v].exists():
                d = recorder.record(c, w / v); q = recorder.columns(d); save_table(q, goal[v]); shutil.rmtree(d); say(day, v, "nProbe rows", len(q["PROTOCOL"])); del q
        if day == "Tuesday-WorkingHours":                                            # guard: with every TTL put back, the capture must give the stored untouched table
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for x in flows:
                    for _, ip, old in x: pe._set_ttl(m, ip, old)
            import filecmp; say(day, "GUARD copy equals source after undo", filecmp.cmp(cap, c, shallow=False))
    finally: shutil.rmtree(w, ignore_errors=True)

for day in CSV: record_day(day)
T = {v: [] for v in V}; XS = []
for day, names in CSV.items():
    load = lambda f: (lambda z: canon({k: z[k] for k in z.files}, TT))(np.load(f)); q = load(repo / f"results/recorded/cic/{day}.plain.npz"); ix = index(str(zp), names)
    L = label(ix, q["IPV4_SRC_ADDR"].astype(str), s(q["L4_SRC_PORT"]), q["IPV4_DST_ADDR"].astype(str), s(q["L4_DST_PORT"]), s(q["PROTOCOL"]), q["FLOW_START_MILLISECONDS"] // 1000); del ix
    keep = ~np.isin(L, ["ambiguous", "unmatched"]); XS.append(np.stack([np.asarray(q[k], dtype=np.float32)[keep] for k in q if k not in dmod.NOT_INPUT], 1))
    for v in V:
        e = load(out / f"{day}.{v}.npz"); bad = [k for k in q if k not in TT and not np.array_equal(q[k], e[k])]; assert not bad, (day, v, bad)
        T[v].append(np.stack([np.asarray(e[k], dtype=np.float32)[keep] for k in TT], 1)); ch = (T[v][-1] != np.stack([np.asarray(q[k], dtype=np.float32)[keep] for k in TT], 1)).any(1); say(day, v, "rows changed", int(ch.sum()), "of", int(keep.sum())); del e
z = np.load(repo / "results/recorded/cic_nprobe.npz"); X = np.concatenate(XS); assert np.array_equal(X, z["X"]), "rows do not match cic_nprobe.npz"
np.savez_compressed(out / "part.npz", **{v: np.concatenate(t) for v, t in T.items()}); os.replace(out / "part.npz", out / "hoy_cic.npz"); say("GUARD rows equal cic_nprobe.npz, saved", len(X))
