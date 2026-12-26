"""Rules in PREREG.md. usage: ackrule.py edits BASE.pcap OUTDIR | ackrule.py natural CAPTURE.pcap OUTDIR NAME      env NPROBE_COLUMNS, B_W, SCRATCH"""
import collections, json, mmap, os, pathlib, shutil, struct, sys, tempfile, time, numpy as np
sys.dont_write_bytecode = True; sys.path[:0] = [os.environ["B_W"], str(pathlib.Path(__file__).resolve().parent)]
import pcapedit as pe, recorder
from battery_local import word
ARMS = {"URG@2": (1, 0x20), "ECE@2": (1, 0x40), "ECE+CWR@2": (1, 0xC0), "PSH+URG@2": (1, 0x28), "CWR@1": (0, 0x80), "CWR@3": (2, 0x80), "AE@2": (1, 0x100), "CWR@2 (known)": (1, 0x80)}
ZERO = {"URG@2", "ECE@2", "ECE+CWR@2", "PSH+URG@2"}; SAME = {"CWR@1", "CWR@3", "AE@2"}; WHO = "175.45.176."
mode, cap, out = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True); w = pathlib.Path(tempfile.mkdtemp(prefix="ack_", dir=os.environ["SCRATCH"]))

def table(p, tag):
    d = recorder.record(p, w / tag); q = recorder.columns(d); K = [str(a) + "|" + str(int(b)) + "|" + str(c) + "|" + str(int(e)) for a, b, c, e, pr in zip(q["IPV4_SRC_ADDR"], q["L4_SRC_PORT"], q["IPV4_DST_ADDR"], q["L4_DST_PORT"], q["PROTOCOL"])]
    n = collections.Counter(k for k, pr in zip(K, q["PROTOCOL"]) if pr == 6); return {k: (c, s, a, int(f)) for k, c, s, a, f, pr in zip(K, q["CLIENT_NW_LATENCY_MS"], q["SERVER_NW_LATENCY_MS"], q["APPL_LATENCY_MS"], q["CLIENT_TCP_FLAGS"], q["PROTOCOL"]) if pr == 6 and n[k] == 1}
try:
    recorder.wake(); res = {}
    if mode == "edits":
        sent = {}
        for p, f, _ in pe.walk(cap):
            if f.src.startswith(WHO) and p.src == f.src and p.sport == f.sport and p.proto == 6: sent.setdefault(id(f), [f, []])[1].append((p.t, p.ip))
        fl = [(v[0], sorted(v[1])) for v in sent.values() if len(v[1]) >= 4]; key = [f"{f.src}|{f.sport}|{f.dst}|{f.dport}" for f, _ in fl]; print(len(fl), "flows", flush=True)
        base, again = table(cap, "p0"), table(cap, "p1"); use = [k for k, c in collections.Counter(key).items() if c == 1 and k in base]; res["plain"] = dict(flows=len(fl), used=len(use), repeat_differs=sum(base[k] != again.get(k) for k in use), client_zero=sum(base[k][0] == 0 for k in use), server_zero=sum(base[k][1] == 0 for k in use), appl_zero=sum(base[k][2] == 0 for k in use)); print("plain", res["plain"], flush=True)
        for name, (i, bits) in ARMS.items():
            g = w / "arm.pcap"; shutil.copyfile(cap, g); c = 0
            with open(g, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for _, v in fl: t = v[i][1]; t += (m[t] & 15) * 4; x = struct.unpack_from("!H", m, t + 12)[0]; c += word(m, t + 12, x | bits, t + 16)
            T = table(g, "a" + str(len(res))); u = [k for k in use if k in T]; n = len(u); r = dict(packets_changed=c, used=n, both_zero=sum(T[k][0] == 0 and T[k][1] == 0 for k in u) / n, client_same=sum(T[k][0] == base[k][0] for k in u) / n, server_same=sum(T[k][1] == base[k][1] for k in u) / n, appl_zero=sum(T[k][2] == 0 for k in u) / n, appl_same=sum(T[k][2] == base[k][2] for k in u) / n)
            r["as_predicted"] = r["both_zero"] >= .99 if name in ZERO else r["client_same"] >= .99 if name in SAME else None; res[name] = r; print(name, {k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()}, flush=True)
        json.dump(res, open(out / "edits.json", "w"), indent=1)
    else:
        S = {}
        for p, f, new in pe.walk(cap):
            if f.proto != 6: continue
            s = S.setdefault(id(f), [f, 0, None]); cl = p.src == f.src and p.sport == f.sport                  # state 1 = SYN seen, 2 = SYN-ACK seen, then the first client packet decides
            if cl and p.flags & 0x12 == 2: s[1] = max(s[1], 1)
            elif not cl and p.flags & 0x12 == 0x12 and s[1] == 1: s[1] = 2
            elif cl and s[1] == 2 and s[2] is None: s[2] = p.flags
        T = table(cap, "n"); key = collections.Counter(f"{s[0].src}|{s[0].sport}|{s[0].dst}|{s[0].dport}" for s in S.values()); G = collections.Counter(); fl = collections.Counter()
        for f, st, x in S.values():
            k = f"{f.src}|{f.sport}|{f.dst}|{f.dport}"
            if key[k] != 1 or k not in T: G["key not usable"] += 1; continue
            if x is None: G["no full handshake", "zero" if T[k][0] == 0 else "not zero"] += 1; continue
            G["ACK only" if x == 0x10 else "other flags", "zero" if T[k][0] == 0 else "not zero"] += 1; fl[hex(x), "zero" if T[k][0] == 0 else "not zero"] += 1
        res = dict(groups={str(k): v for k, v in G.items()}, flags={str(k): v for k, v in fl.most_common(20)}); print(sys.argv[4], json.dumps(res, indent=1), flush=True); json.dump(res, open(out / f"natural_{sys.argv[4]}.json", "w"), indent=1)
finally: shutil.rmtree(w, ignore_errors=True)
print("DONE", mode, time.strftime("%I:%M %p"))
