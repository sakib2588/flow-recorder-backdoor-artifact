"""Rebuild the rows N8 asked (same code and seed as exact.py, from its recorded tables; read only) and test two things."""
import sys, csv, json, random, math, hashlib, collections, pathlib, re
sys.dont_write_bytecode = True
H = pathlib.Path(__file__).resolve().parent; N8 = H.parent / "n8_exact"; sys.path.insert(0, str(N8))
import fam_enum as E
src = (N8 / "exact.py").read_text()
COLS = [l.split()[0] for l in open(H / "snap/auto/r3/goflows.txt") if " FOUND " in l]; COLS = [c for c in COLS if "Milliseconds" not in c and "_interPacket" not in c]
val = lambda x: None if x in ("", "nan", "NaN") else float(x)
K = lambda r: tuple(None if v is None else round(v, 6) for v in r)
out = {}
for fam in ("joint", "length", "window", "flags", "ttl"):
    rows = list(csv.DictReader(open(N8 / f"work/{fam}_rec/o.csv"))); by = collections.defaultdict(list)
    for r in rows:
        c = (r["sourceIPAddress"], int(r["sourceTransportPort"])) if r["sourceTransportPort"] != "5555" else (r["destinationIPAddress"], int(r["destinationTransportPort"])); by[E.key(*c)].append(r)
    U = {}; EVERY = set()
    for k, L in by.items():
        for r in L: EVERY.add(K(tuple(val(r[c]) for c in COLS)))
        if len(L) == 1 and L[0]["sourceTransportPort"] != "5555": v = tuple(val(L[0][c]) for c in COLS); U.setdefault(K(v), v)
    ns = dict(G=random.Random(20261231), U=U, COLS=COLS, K=K, random=random, math=math, hashlib=hashlib, collections=collections, fam=fam)
    code = src[src.index("    G=random.Random(20261231)"):src.index("    if CAP: G.shuffle(Q)")]
    exec("if True:\n" + code, ns)
    Q = ns["Q"]; no = [v for _, v in Q if K(v) not in U]
    i = {n: COLS.index(n) for n in COLS}
    def crude(v):
        for d in ("forward", "backward"):
            n = v[i[f"apply(packetTotalCount,{d})"]]
            if not n: continue
            for f in ("ipTTL", "ipTotalLength", "tcpWindowSize"):
                mn, me, mx, sd = (v[i[f"apply({s}({f}),{d})"]] for s in ("min", "mean", "max", "stdev"))
                if not mn - 1e-9 <= me <= mx + 1e-9: return "min<=mean<=max broken"
                if mn == mx and sd: return "spread without range"
                if abs(me * n - round(me * n)) > 1e-4: return "mean is not sum/count"
                if f == "ipTotalLength" and abs(v[i[f"apply(octetTotalCount,{d})"]] - me * n) > 1e-4: return "octets differ from mean x count"
        return "none of these"
    c = collections.Counter(crude(v) for v in no)
    out[fam] = dict(rows_written_any=len(EVERY), complete_set_used=len(U), rows_only_from_split_parts=len(EVERY - set(U)), unwritable_asked=len(no),
                    unwritable_that_a_split_part_wrote=sum(K(v) in EVERY for v in no), crude=dict(c))
    print(fam, out[fam], flush=True)
json.dump(out, open(H / "review_n8.json", "w"), indent=1)
