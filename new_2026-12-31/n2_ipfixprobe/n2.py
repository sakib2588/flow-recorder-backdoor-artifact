"""n2.py columns|cut|limits|learn|solve|compare : PLAN_N2.md. The frozen programs of auto/ are executed unchanged; infer.table is the ipfixprobe adapter."""
import sys, os, json, types, pathlib, shutil, collections, pickle

N = pathlib.Path(__file__).resolve().parent
A = N.parent / "auto"
REC = "ipfixprobe"
STAGE = sys.argv[1]
sys.path[:0] = [str(N), str(A / "g4"), str(A / "g2")]
import n2_adapter as ad

PRIMARY = ("pkts_fwd pkts_rev bytes_fwd bytes_rev flags_fwd flags_rev start_ms end_ms sttl dttl sflg dflg stcpw dtcpw "
           "stcpo dtcpo stcpm dtcpm tcpsynsize").split()
DAY = N.parent / "repair3/Tuesday.pcap"
CACHE = N / "work/tuesday.pkl"


def prepare():
    for d in ("r3", "g2", "g4", "work"):
        (N / d).mkdir(exist_ok=True)
    for f in ("check.py", "probe3.py"):
        shutil.copyfile(A / "r3" / f, N / "r3" / f)
    for d, fs in (("r3", ("train.json", "train.pcap", "test.json", "test.pcap")), ("g2", ("cap_a.json", "cap_a.pcap", "cap_b.json", "cap_b.pcap"))):
        for f in fs:
            if not (N / d / f).exists():
                (N / d / f).symlink_to(A / d / f)


def tuesday():
    if not CACHE.exists():
        rows = list(ad.records(DAY, N / "work/tuesday"))
        pickle.dump(rows, open(CACHE, "wb"))
    return pickle.load(open(CACHE, "rb"))


def module(name, path, where):
    """the head of a frozen program (before its __main__ block) as a module that believes it lives at `where`"""
    head, sep, tail = path.read_text().partition('\nif __name__')
    m = types.ModuleType(name)
    m.__file__ = str(where)
    sys.modules[name] = m
    exec(compile(head, str(path), "exec"), m.__dict__)
    return m, (sep + tail).lstrip("\n")


def run_tail(m, tail, path):
    m.__dict__["__name__"] = "__main__"
    exec(compile(tail, str(path), "exec"), m.__dict__)


def frozen():
    sys.argv = ["x", REC]
    infer, it = module("infer", A / "r3/infer.py", N / "r3/infer.py")
    infer.table = ad.table
    cut, ct = module("cut", A / "r3/cut.py", N / "r3/cut.py")
    cut.cn = ("pkts_fwd", "pkts_rev")
    return infer, it, cut, ct


prepare()
if STAGE == "columns":
    rows = tuesday()
    varies = [c for c in PRIMARY if len({v.get(c) for _, v in rows}) > 1]
    json.dump(dict(records=len(rows), varying=varies, constant=[c for c in PRIMARY if c not in varies]), open(N / "columns.json", "w"))
    print("Tuesday records", len(rows), "| primary columns that vary", len(varies), "of", len(PRIMARY), "| constant", [c for c in PRIMARY if c not in varies])
elif STAGE == "cut":
    infer, it, cut, ct = frozen()
    os.chdir(N / "r3")
    run_tail(cut, ct, A / "r3/cut.py")
elif STAGE == "limits":
    os.chdir(N / "g2")
    for cap in ("cap_a", "cap_b"):
        out = []
        for (a, sp, b, dp), v in ad.records((N / "g2" / f"{cap}.pcap").resolve(), N / "g2" / f"w_{cap}"):
            s = [v["pkts_fwd"], v["bytes_fwd"], v["pkts_rev"], v["bytes_rev"]]
            port, s = (sp, s) if sp != 5555 else (dp, s[2:] + s[:2])
            out.append(dict(port=port, client_packets=s[0], client_bytes=s[1], server_packets=s[2], server_bytes=s[3]))
        json.dump(out, open(f"rows_{REC}_{cap}.json", "w"))
        print(REC, cap, "rows", len(out))
    sys.argv = ["limits.py", REC]
    exec(compile((A / "g2/limits.py").read_text(), "limits.py", "exec"), {"__name__": "__main__"})
elif STAGE == "learn":
    infer, it, cut, ct = frozen()
    os.chdir(N / "r3")
    run_tail(infer, it, A / "r3/infer.py")
elif STAGE == "solve":
    infer, it, cut, ct = frozen()
    rows = tuesday()
    os.chdir(N / "g4")
    sys.argv = ["bridge4.py", REC, "3000", "tue", "Tuesday"]
    br, tail = module("bridge4n2", A / "g4/bridge4.py", N / "g4/bridge4.py")

    def cases():
        g = br.__dict__
        T = collections.defaultdict(list)
        for (a, sp, b, dp), v in rows:
            k = (g["ip"](a), sp, g["ip"](b), dp)
            T[min(k, k[2:] + k[:2])].append((k, v))
        C = g["conns"](DAY)
        n = collections.Counter()
        for k, pk in C.items():
            L = T.get(min(k, k[2:] + k[:2]), [])
            n["one row" if len(L) == 1 else "several rows" if L else "no row"] += 1
            if len(L) == 1:
                if L[0][0] != k:
                    n["sides swapped"] += 1
                    continue
                yield "Tuesday", pk, {c: float(x) for c, x in L[0][1].items()}
        print("Tuesday connections", len(C), dict(n))

    br.cases = cases
    run_tail(br, tail, A / "g4/bridge4.py")
elif STAGE == "compare":
    infer, it, cut, ct = frozen()
    sys.argv = ["compare4.py", REC, "tue"]
    exec(compile((A / "g4/compare4.py").read_text(), "compare4.py", "exec"), {"__name__": "__main__", "__file__": str(N / "g4/compare4.py")})
