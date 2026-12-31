"""N13. ex.py STAGE : the frozen learner and solver on tcptrace. Only this file is new (the adapter and the runner).
stages: vary | cut | limits | learn | check | build"""
import sys, os, json, csv, re, struct, subprocess, pathlib, collections, hashlib, math, io, contextlib, textwrap, multiprocessing as mp
H = pathlib.Path(__file__).resolve().parent; S = H / "snap/auto"; CAP = H / "snap/n7_fresh/work"; W = H / "out"; W.mkdir(exist_ok=True)
sys.path[:0] = [str(S / "r3"), str(S / "g4")]
import numpy as np, infer
REC = "tcptrace"; CHECK_CAP = "ctu20"; TEST_CAPS = ("ctu21", "ctu23", "ctu24", "ctu26", "ctu28")
ID = ("conn_#", "host_a", "host_b", "port_a", "port_b")
NUM = re.compile(r"^-?\d+(\.\d+)?$")

def record(cap):
    """rows of the recorder, one dict a connection, forward = client (the side not on port 5555 in probes, else the first sender)"""
    p = subprocess.run([str(H / "tcptrace"), "-l", "--csv", "-n", str(cap)], capture_output=True, text=True, timeout=1800, env={**os.environ, "LD_LIBRARY_PATH": str(H / "lib")})
    lines = p.stdout.splitlines(); at = next(i for i, l in enumerate(lines) if l.startswith("conn_#,"))
    names = [x.strip() for x in lines[at].split(",") if x.strip()]; out = []
    for l in lines[at + 1:]:
        v = [x.strip() for x in l.split(",")]
        if len(v) < len(names): continue
        r = dict(zip(names, v))
        if r["port_a"] == "5555":
            r = {(k[:-4] + ("_b2a" if k.endswith("_a2b") else "_a2b") if k.endswith(("_a2b", "_b2a")) else {"host_a": "host_b", "host_b": "host_a", "port_a": "port_b", "port_b": "port_a"}.get(k, k)): x for k, x in r.items()}
        d = {}
        for k, x in r.items():
            if k in ID: d[k] = x
            elif "/" in x: a, b = x.split("/", 1); d[k + ".1"] = a if NUM.match(a) else "nan"; d[k + ".2"] = b if NUM.match(b) else "nan"
            else: d[k] = x if NUM.match(x) else "nan"
        out.append(d)
    return out

_orig = infer.table
def table(rec, cap, w):
    if rec != REC: return _orig(rec, cap, w)
    n = collections.defaultdict(list)
    for r in record(cap): n[int(r["port_a"])].append(r)
    return {p: {k: infer.num(v) for k, v in r[0].items() if k not in ID} for p, r in n.items() if len(r) == 1}, sum(len(r) > 1 for r in n.values())
infer.table = table

def main_of(path, ns, argv):
    """run the frozen file's own __main__ block with the adapter in place"""
    src = path.read_text().split('if __name__ == "__main__":', 1) if 'if __name__ == "__main__":' in path.read_text() else path.read_text().split('if __name__=="__main__":', 1)
    sys.argv = argv; exec(compile(textwrap.dedent(src[1].lstrip(" ") if src[1].startswith(" sys") else src[1]), str(path), "exec"), ns)

def pcap(f):
    with open(f, "rb") as o: d = o.read()
    o = 24; le = "<" if d[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"; nano = d[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    while o + 16 <= len(d):
        s, u, n, _ = struct.unpack(le + "IIII", d[o:o + 16]); r = d[o + 16:o + 16 + n]; o += 16 + n; yield s + u / (1e9 if nano else 1e6), r

def real_conns(cap):
    C = {}
    if open(cap, "rb").read(4) == b"\x0a\x0d\x0d\x0a": raise SystemExit("pcapng: " + str(cap))
    for t, r in pcap(cap):
        if r[12:14] != b"\x08\0" or len(r) < 54 or r[23] != 6: continue
        h = (r[14] & 15) * 4; L = struct.unpack("!H", r[16:18])[0]; q = r[14 + h:]
        if len(q) < 16: continue
        sp, dp, sq, ak = struct.unpack("!HHII", q[:12]); k = (".".join(map(str, r[26:30])), sp, ".".join(map(str, r[30:34])), dp); rk = (k[2], k[3], k[0], k[1])
        side = 1 if rk in C else 0; key = rk if side else k
        C.setdefault(key, []).append(dict(side=side, fl=q[13], win=struct.unpack("!H", q[14:16])[0], ttl=r[22], tos=r[15], id=struct.unpack("!H", r[18:20])[0], ipl=L, pay=L - h - (q[12] >> 4) * 4, seq=sq, ack=ak, t=t))
    return C

def real_rows(cap):
    """connections of a capture written by the recorder as exactly one row: (key, packets, row)"""
    C = real_conns(cap); T = collections.defaultdict(list)
    for r in record(cap):
        a = (r["host_a"], int(r["port_a"]), r["host_b"], int(r["port_b"])); b = (a[2], a[3], a[0], a[1]); T[min(a, b)].append((a, r))
    n = collections.Counter(); out = []
    for k, pk in C.items():
        L = T.get(min(k, (k[2], k[3], k[0], k[1])), [])
        n["one row" if len(L) == 1 else "several rows" if L else "no row"] += 1
        if len(L) == 1:
            if L[0][0] != k: n["sides swapped"] += 1; continue
            out.append((k, pk, {c: infer.num(v) for c, v in L[0][1].items() if c not in ID}))
    return out, dict(n)

def varying():
    R, n = real_rows(CAP / f"{CHECK_CAP}.pcap")
    cols = [c for c in R[0][2] if len({x for x in (r[c] for _, _, r in R) if not math.isnan(x)}) >= 2]
    json.dump(dict(capture=CHECK_CAP, connections=n, rows=len(R), all_columns=len(R[0][2]), varying=cols), open(W / "varying.json", "w"), indent=1)
    print("rows", len(R), n, "columns", len(R[0][2]), "varying", len(cols)); print(" ".join(cols))

def rules_and_context():
    """the prelude of the frozen check.py: learned rules, blank rule, end rule"""
    import cut
    sys.argv = ["check.py", REC, "real", "x"]; ns = {"__file__": str(S / "r3/check.py"), "__name__": "frozen_check"}
    exec((S / "r3/check.py").read_text().split("bad=collections.defaultdict(list); n=0;")[0], ns)
    return ns

def check():
    ns = rules_and_context(); import cut
    V = json.load(open(W / "varying.json"))["varying"]; rules = ns["rules"]
    R, _ = real_rows(CAP / f"{CHECK_CAP}.pcap"); bad = collections.Counter(); whole = 0
    for k, pk, row in R:
        infer.mark_old(pk); q = pk[:cut.ends(pk, *ns["END"])]; w = True
        for c, h in rules.items():
            v = ns["sel"](h, q); y = np.nan if ns["B"][c][min(len(v), 2)] else float(infer.AGG[h[4]](v)) if v else 0.
            if not (np.isnan(y) and np.isnan(row[c])) and not infer.same(np.array([y]), np.array([row[c]]))[0]: bad[c] += 1; w = False
        whole += w
    hit = [c for c in V if c in rules]
    res = dict(varying=len(V), learned_of_varying=len(hit), share=len(hit) / len(V), learned_all=len(rules), rows=len(R), rows_right_in_every_learned_column=whole,
               learned_but_wrong_on_real_rows={c: n for c, n in bad.most_common()}, rules={c: f"{h[4]} of {h[3]}, {h[0]}, {h[1]}, {h[2]}" for c, h in rules.items()}, end_rule=ns["END"])
    json.dump(res, open(W / "check.json", "w"), indent=1); print(json.dumps({k: v for k, v in res.items() if k != "rules"})); [print(" ", c, "=", r) for c, r in res["rules"].items()]

def frame(p, k, j):
    import probe3
    port = 10000 + k; side = p["side_n"]; a = ("10.1.0.1", "10.2.0.1", port, 5555)
    return probe3.frame(p, *(a if not side else (a[1], a[0], a[3], a[2])))

def solve_one(row):
    import gsolve, signal
    class Late(BaseException): pass
    def late(*_): raise Late()
    signal.signal(signal.SIGALRM, late); signal.alarm(60)
    try:
        ns = CTX; a = gsolve.solve({c: ns["rules"][c] for c in row}, ns["BL"], ns["E2"], row, max_packets=200, max_steps=20000, ranges={"IP length": (40, 65535)}, limits=ns["LIM"])
        return a["status"], str(a["columns"] or a["reason"])[:160], a["packets"], list(a["not_handled"])
    except Late: return "TIMEOUT", "60 s", [], []
    except Exception as e: return "CRASH", repr(e)[:160], [], []
    finally: signal.alarm(0)

def build(want=3000):
    global CTX
    ns = rules_and_context(); rules = ns["rules"]
    ns["E2"] = (ns["END"][1] != "never", ns["END"][0] != "never"); ns["LIM"] = json.load(open(S / f"g2/limits_{REC}.json")); ns["BL"] = {c: tuple(k for k in (0, 1) if ns["B"][c][k]) or None for c in rules}; CTX = ns
    pool = []; left = collections.Counter()
    for cap in TEST_CAPS:
        R, n = real_rows(CAP / f"{cap}.pcap"); left.update(n)
        for k, pk, row in R:
            if not 2 <= len(pk) <= 200: left["not 2 to 200 packets"] += 1; continue
            pool.append((hashlib.md5(f"{cap}{k}".encode()).hexdigest(), cap, {c: (None if math.isnan(row[c]) else row[c]) for c in rules}))
    pool.sort(key=lambda x: x[0]); Z = pool[:want]; print("usable", len(pool), "taken", len(Z), dict(left), flush=True)
    with mp.get_context("fork").Pool(4) as p: O = p.map(solve_one, [z[2] for z in Z], chunksize=4)
    st = collections.Counter(o[0] for o in O); print("solver", dict(st), flush=True)
    frames = []; built = [i for i, o in enumerate(O) if o[0] == "BUILT"]; ident = 0
    for k, i in enumerate(built):
        seq = [1000, 5000]
        for j, pkt in enumerate(O[i][2]):
            side = int(pkt["side"] == "server"); fl = pkt["flags"]; pay = pkt["IP length"] - 40
            spec = dict(seq=seq[side], ack=seq[1 - side] if fl & 16 else 0, fl=fl, win=pkt["window"], pay=pay, tos=pkt["TOS byte"], id=(j + 1) & 65535, ttl=pkt["TTL"], side_n=side)
            seq[side] = (seq[side] + pay + bool(fl & 3)) & 0xffffffff
            frames.append((pkt.get("us", j * 1000), k, j, frame(spec, k, j)))
    frames.sort(key=lambda x: x[:3])
    with open(W / "rebuilt.pcap", "wb") as o:
        o.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for us, k, j, fr in frames: us = int(us); o.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(fr), len(fr)) + fr)
    by = collections.defaultdict(list)
    for r in (record(W / "rebuilt.pcap") if built else []): by[int(r["port_a"])].append(r)
    miss = collections.Counter(); ok = 0; per = collections.Counter()
    for k, i in enumerate(built):
        L = by.get(10000 + k, []); row = Z[i][2]
        if len(L) != 1: miss["not one row"] += 1; continue
        bad = [c for c in rules if not ((row[c] is None and math.isnan(infer.num(L[0].get(c, "nan")))) or (row[c] is not None and infer.same(np.array([infer.num(L[0].get(c, "nan"))]), np.array([row[c]]))[0]))]
        if bad: miss.update(bad)
        else: ok += 1
    res = dict(recorder=REC, usable=len(pool), rows=len(Z), learned_columns=len(rules), solver=dict(st), built=len(built), identical=ok, share_identical=ok / len(built) if built else 0.0,
               impossible_share=st["IMPOSSIBLE"] / len(Z) if Z else 0.0, not_handled=sorted({c for o in O for c in o[3]}), misses=dict(miss.most_common()),
               why_not_built=collections.Counter(f"{o[0]}: {o[1][:80]}" for o in O if o[0] != "BUILT").most_common(6))
    json.dump(res, open(W / "build.json", "w"), indent=1); print(json.dumps(res, indent=1))

if __name__ == "__main__":
    stage = sys.argv[1]
    if stage == "vary": varying()
    elif stage == "cut":
        import cut; cut.H = S / "r3"; cut.rec = REC; cut.cn = ("total_packets_a2b", "total_packets_b2a")
        main_of(S / "r3/cut.py", cut.__dict__, ["cut.py", REC])
    elif stage == "limits":
        for c in ("cap_a", "cap_b"):
            out = []
            for r in record(S / f"g2/{c}.pcap"):
                a, b = int(infer.num(r["total_packets_a2b"])), int(infer.num(r["total_packets_b2a"]))
                out.append(dict(port=int(r["port_a"]), client_packets=a, client_bytes=int(infer.num(r["actual_data_bytes_a2b"])) + 40 * a, server_packets=b, server_bytes=int(infer.num(r["actual_data_bytes_b2a"])) + 40 * b))
            json.dump(out, open(S / f"g2/rows_{REC}_{c}.json", "w")); print(c, "rows", len(out))
        p = subprocess.run([sys.executable, "limits.py", REC], cwd=S / "g2", capture_output=True, text=True, timeout=1800); print(p.stdout[-1500:], p.stderr[-800:])
    elif stage == "learn":
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf): main_of(S / "r3/infer.py", infer.__dict__, ["infer.py", REC])
        (S / f"r3/{REC}.txt").write_text(buf.getvalue()); print(buf.getvalue())
    elif stage == "check": check()
    elif stage == "build": build()
