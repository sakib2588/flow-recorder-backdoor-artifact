"""infer.py RECORDER : record a training and a held-out probe capture, keep every hypothesis that matches each output field exactly, test it on held-out flows."""
import csv, gzip, io, json, pathlib, re, subprocess, sys, itertools, numpy as np
H = pathlib.Path(__file__).resolve().parent; B = H.parent.parent.parent; W = pathlib.Path("LOCAL_PATH")
def go(*a, **k): r = subprocess.run([*map(str, a)], capture_output=True, text=True, timeout=120, **k); assert r.returncode == 0, r.stderr[-400:]; return r.stdout
def num(x):
    x = str(x).strip()
    try: return float(x)
    except ValueError: pass
    try: return float(int(x, 16))
    except ValueError: return np.nan
def table(rec, cap, w):
    """client port -> {field: number}; ports with more than one record are left out."""
    w.mkdir(parents=True, exist_ok=True); (w / "in.pcap").unlink(missing_ok=True); (w / "in.pcap").symlink_to(cap); rows = []
    if rec == "goflows":
        f = []
        for d in ("forward", "backward"):
            f += [{"apply": [{s: [k]}, d]} for k in ("ipTTL", "ipTotalLength", "tcpWindowSize", "_interPacketTimeSeconds") for s in ("min", "mean", "max", "stdev")] + [{"apply": [k, d]} for k in ("packetTotalCount", "octetTotalCount", "tcpSynTotalCount", "tcpAckTotalCount", "tcpFinTotalCount", "tcpPshTotalCount", "_tcpCwrTotalCount")]
        json.dump({"active_timeout": 1800, "idle_timeout": 300, "bidirectional": True, "features": ["sourceTransportPort", "flowStartMilliseconds", "flowDurationMilliseconds"] + f, "key_features": "sourceIPAddress destinationIPAddress sourceTransportPort destinationTransportPort protocolIdentifier".split()}, open(w / "s.json", "w"))
        go(W / "go-flows", "run", "features", "s.json", "export", "csv", "o.csv", "source", "libpcap", "in.pcap", cwd=w); rows = [(r["sourceTransportPort"], r) for r in csv.DictReader(open(w / "o.csv"))]
    if rec == "argus":
        F = "sport dport spkts dpkts sbytes dbytes sttl dttl stos dtos swin dwin sipid dipid smeansz dmeansz smaxsz sminsz dmaxsz dminsz sappbytes dappbytes stcpb dtcpb".split()
        (w / "o.argus").unlink(missing_ok=True); go(W / "argus-bin/argus", "-S", "3600", "-r", "in.pcap", "-w", "o.argus", cwd=w); rows = [(l.split(",")[0], dict(zip(F, l.split(",")))) for l in go(W / "argus-bin/ra", "-r", "o.argus", "-n", "-c", ",", "-s", *F, cwd=w).splitlines()[1:]]
    if rec == "tstat":
        import shutil; shutil.rmtree(w / "o", ignore_errors=True); go(B / "rec2_2026-12-25/src_tstat/tstat/tstat", "-s", "o", "in.pcap", cwd=w)
        for f in (w / "o").rglob("log_tcp_*complete*"):
            t = (gzip.open(f, "rt") if f.suffix == ".gz" else open(f)).read().splitlines()
            for l in t[1:]: v = l.split(); h = [x.split(":")[0] for x in t[0].lstrip("#").split()]; rows.append((v[1], dict(zip(h if len(h) == len(v) else [f"c{i+1}" for i in range(len(v))], v))))
    if rec == "nfpcapd":
        import shutil; shutil.rmtree(w / "o", ignore_errors=True); (w / "o").mkdir(); go(B / "rec2_2026-12-25/prefix/bin/nfpcapd", "-r", "in.pcap", "-w", "o", "-e", "120,60", "-o", "fat", cwd=w)
        for f in (w / "o").rglob("nfcapd.*"):
            for l in go(B / "rec2_2026-12-25/prefix/bin/nfdump", "-r", f, "-q", "-o", "ndjson").splitlines():
                if l.startswith("{") and json.loads(l).get("src_port") != 5555: rows.append((str(json.loads(l)["src_port"]), json.loads(l)))
    if rec == "yaf":
        (w / "o.yaf").unlink(missing_ok=True); go(B / "yaf_2026-12-25/prefix/bin/yaf", "--in", "in.pcap", "--out", "o.yaf", "--idle-timeout", "60", "--active-timeout", "120", "--no-stats", cwd=w)
        for b in re.split(r"(?m)^--- data record \d+ ---.*$", go(B / "yaf_2026-12-25/prefix/bin/ipfixDump", "--yaf", "--data", "--in", "o.yaf", cwd=w))[1:]:
            d = {k: v for k, v in re.findall(r"(?m)^\s*\([\d/]+\)\s+(\w+) : (\S+)\s*$", b)}; d.get("sourceTransportPort") and rows.append((d["sourceTransportPort"], d))
    if rec == "nprobe": rows = [(r["L4_SRC_PORT"], {k: v for k, v in r.items() if "ADDR" not in k}) for r in json.load(open(H / f"np_{cap.stem}.json")) if r["L4_SRC_PORT"] != 5555]
    n = {}; [n.setdefault(int(float(p)), []).append(r) for p, r in rows]; return {p: {k: num(v) for k, v in r[0].items()} for p, r in n.items() if len(r) == 1}, sum(len(r) > 1 for r in n.values())
SIDE = {"client": lambda p: p["side"] == 0, "server": lambda p: p["side"] == 1, "both sides": lambda p: True}
COND = {"every packet": lambda p: True, "packets without SYN": lambda p: not p["fl"] & 2, "SYN packets": lambda p: p["fl"] & 2, "packets without FIN or RST": lambda p: not p["fl"] & 5, "packets with payload": lambda p: p["pay"] > 0, "packets without payload": lambda p: p["pay"] == 0, "repeated data": lambda p: p["old"]}
POS = {"all": lambda L: L, "but the first": lambda L: L[1:], "but the last": lambda L: L[:-1], "the first": lambda L: L[:1], "the second": lambda L: L[1:2], "the last": lambda L: L[-1:]}
EXT = {"TTL": lambda p: p["ttl"], "window": lambda p: p["win"], "TOS byte": lambda p: p["tos"], "IP ID": lambda p: p["id"], "IP length": lambda p: 40 + p["pay"], "frame length": lambda p: 54 + p["pay"], "payload": lambda p: p["pay"], "flags": lambda p: p["fl"], "gap on its side, s": lambda p: p["gap"], "gap, s": lambda p: p["gapb"], "gap on its side, whole s": lambda p: round(p["gap"] * 1e6) // 10**6, "gap, whole s": lambda p: round(p["gapb"] * 1e6) // 10**6, "arrival us": lambda p: round(p["t"] * 1e6), "arrival ms": lambda p: round(p["t"] * 1e6) // 1000, "sequence number": lambda p: p["seq"], "one": lambda p: 1, **{f"{n} bit": (lambda b: lambda p: int(bool(p["fl"] & b)))(b) for n, b in dict(SYN=2, FIN=1, RST=4, PSH=8, ACK=16, CWR=128).items()}}
def ored(v):
    o = 0
    for x in v: o |= int(x)
    return o
def least0(v):
    s = 0
    for x in v: s = x if s == 0 or x < s else s
    return s
def first0(v): return next((x for x in v if x), 0)
def mark_old(pk):
    """a packet with payload whose bytes the same side already sent"""
    top = {}; last = {}; prev = None
    for p in pk: p["gap"] = p["t"] - last.get(p["side"], p["t"]); p["gapb"] = p["t"] - (p["t"] if prev is None else prev); last[p["side"]] = prev = p["t"]      # round 3
    for p in pk: e = p["seq"] + p["pay"] + bool(p["fl"] & 3); p["old"] = p["pay"] > 0 and p["side"] in top and e <= top[p["side"]]; top[p["side"]] = max(e, top.get(p["side"], 0))
AGG = {"least, 0 = not set": least0, "first that is not 0": first0, "least not 0": lambda v: min((x for x in v if x), default=0), "sum": sum, "min": min, "max": max, "mean": np.mean, "st. dev. (n-1)": lambda v: np.std(v, ddof=1) if len(v) > 1 else 0., "st. dev. (n)": np.std, "OR": ored, "range": lambda v: max(v) - min(v), "range, thousands": lambda v: (max(v) - min(v)) // 1000}
def hyps():
    for s, c, p, e in itertools.product(SIDE, COND, POS, EXT):
        for a in AGG:
            single = p in ("the first", "the second", "the last")
            if single and a != "max" or e == "one" and a != "sum" or a == "OR" and e not in ("flags", "TOS byte", "TTL", "window") or e == "flags" and a != "OR" and not single or e.endswith("bit") and a not in ("sum",) or e == "sequence number" and not single: continue
            if e == "arrival ms" and a not in ("min", "max", "range") or "not" in a and (p != "all" and a.startswith("first") or e not in ("TTL", "window", "TOS byte", "IP length", "IP ID")) or c == "repeated data" and p != "all": continue
            if (e == "arrival us") != (a == "range, thousands") or e == "arrival us" and c != "every packet": continue      # round 3
            if e.startswith("gap") and (c != "every packet" or a not in ("sum", "min", "max", "mean", "st. dev. (n-1)", "st. dev. (n)")) or e.startswith("gap, ") and s != "both sides" or e.startswith("gap on") and s == "both sides": continue      # round 3
            yield s, c, p, e, a
def values(fl):
    hs = list(hyps()); M = np.full((len(hs), len(fl)), np.nan); sel = {}
    for j, f in enumerate(fl):
        cache = {}
        for i, (s, c, p, e, a) in enumerate(hs):
            k = (s, c, p, e)
            if k not in cache: cache[k] = [EXT[e](x) for x in POS[p]([x for x in f["pk"] if SIDE[s](x) and COND[c](x)])]
            v = cache[k]; M[i, j] = AGG[a](v) if v else 0
    return hs, M
def same(a, b): return np.abs(a - b) <= np.minimum(1e-6 * np.maximum(1, np.abs(b)), 5e-3)      # round 2: was up to 6e-4 of the value, too loose
if __name__ == "__main__":
    sys.path.insert(0, str(H.parent / "g4")); import timesolve
    rec = sys.argv[1]; sets = []
    for tag in ("train", "test"):
        fl = json.load(open(H / f"{tag}.json")); [mark_old(f["pk"]) for f in fl]; t, multi = table(rec, H / f"{tag}.pcap", H / "work" / f"{rec}_{tag}"); fl = [f for f in fl if f["port"] in t]; import cut; END = json.load(open(H / f"end_{rec}.json"))["end_rule"]; [f.update(pk=f["pk"][:cut.ends(f["pk"], *END)]) for f in fl]; LIM = json.load(open(H.parent / "g2" / f"limits_{rec}.json")); n0 = len(fl); fl = [f for f in fl if not timesolve.breaks_limit([dict(us=round(p["t"] * 1e6), side=("client", "server")[p["side"]], flags=p["fl"]) for p in f["pk"]], LIM)]; print("left out, a time limit is near:", n0 - len(fl)); print(rec, tag, len(fl), "flows with one record,", multi, "with several"); sets.append((fl, t))
    (f1, t1), (f2, t2) = sets; hs, M = values(f1); names = list(t1[f1[0]["port"]]); keep = {}
    for n in names:
        y = np.array([t1[f["port"]].get(n, np.nan) for f in f1])
        if np.isnan(y).mean() > .5: continue
        ok = ~np.isnan(y); y = y[ok]
        if len(set(y)) < 2: print(f"  {n:34s} constant {y[0]}"); continue
        # queries needed: how many flows until the survivor set stops shrinking
        E = same(M[:, ok], y); live = np.flatnonzero(E.all(1)); c = np.cumprod(E, 1).sum(0); need = int(np.argmax(c == len(live))) + 1; keep[n] = (live, need, E.mean(1).max(), int(E.mean(1).argmax()))
    _, T = values(f2); res = {}
    for n, (live, need, best, bi) in keep.items():
        y = np.array([t2[f["port"]].get(n, np.nan) for f in f2]); ok = ~np.isnan(y)
        if len(live): i = live[0]; print(f"  {n:34s} FOUND {len(live):3d} left after {need:3d} flows | held out {same(T[i, ok], y[ok]).mean():.4f} | {hs[i][4]} of {hs[i][3]}, {hs[i][0]}, {hs[i][1]}, {hs[i][2]}")
        else: print(f"  {n:34s} none; best {best:.3f}: {hs[bi][4]} of {hs[bi][3]}, {hs[bi][0]}, {hs[bi][1]}, {hs[bi][2]}")
