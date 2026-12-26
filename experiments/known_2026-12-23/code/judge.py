"""Give every prediction of RULES_KNOWN its word. usage: judge.py TRUTH.json DIR   (DIR holds nprobe46.1.jsonl nprobe46.2.jsonl nprobe73.* goflows.* argus.*)"""
import collections, json, pathlib, sys

CNT = [("EQ_1", 1, 1), ("2_5", 2, 5), ("5_32", 6, 32), ("32_64", 33, 64), ("64_96", 65, 96), ("96_128", 97, 128), ("128_160", 129, 160), ("160_192", 161, 192), ("192_224", 193, 224), ("224_255", 225, 255)]
def bucket(t): return next(n for n, a, b in CNT if a <= t <= b)
def num(r, k): v = r.get(k, None); return None if v is None or v == "" else float(str(v).replace(",", ""))
def cl(f): return [p for p in f["packets"] if p[1] == "c"]
def ends(v): return (float(min(v)), float(max(v))) if v else (0.0, 0.0)

def load(path, sp, dp, time):
    q = collections.defaultdict(list)
    for r in map(json.loads, open(path)):
        a, b = int(float(r[sp] or 0)) if str(r[sp]).replace(".", "").isdigit() else -1, int(float(r[dp] or 0)) if str(r[dp]).replace(".", "").isdigit() else -1
        port, back = (a, False) if a >= 20000 else (b, True); r["_back"] = back; q[port].append(r)
    for v in q.values(): v.sort(key=lambda r: str(r[time]).rjust(24))                       # Argus writes a clock time, the others a number; both sort right as text of one width
    return q

def mm(r): return num(r, "MIN_TTL"), num(r, "MAX_TTL")
def counters(r): return {n: num(r, "NUM_PKTS_TTL_" + n) for n, _, _ in CNT}
def want_counts(f): c = collections.Counter(bucket(p[2]) for p in cl(f)); return tuple(sorted((k, float(v)) for k, v in c.items()))
def got_counts(r, f): c = counters(r); rep = {bucket(p[2]) for p in f["packets"] if p[1] == "s"}; return None if None in c.values() else tuple(sorted((k, v) for k, v in c.items() if v and k not in rep))
def reply_count(r, f): c = counters(r); return c[bucket(next(p[2] for p in f["packets"] if p[1] == "s"))]
def wins(f): return ends([p[3] for p in cl(f)])

NP, W73 = ("nprobe46", "nprobe73"), ("nprobe73",)
has_reply = lambda f: any(p[1] == "s" for p in f["packets"])
# name, recorders, which flows, expected value, observed value
P = [("1 nProbe MIN and MAX use client packets 2 to the last", NP, lambda k, f: k[0] in "AB" and not has_reply(f), lambda f: ends([p[2] for p in cl(f)[1:]]), lambda r, f: mm(r)),
     ("2 a reply never changes MIN or MAX", NP, lambda k, f: k[0] in "AB" and has_reply(f), lambda f: ends([p[2] for p in cl(f)[1:]]), lambda r, f: mm(r)),
     ("3 the first packet is left out, not the SYN", NP, lambda k, f: k[0] in "CD", lambda f: ends([p[2] for p in cl(f)[1:]]), lambda r, f: mm(r)),
     ("4 the TTL counters include client packet 1", W73, lambda k, f: k[0] in "AB", want_counts, got_counts),
     ("5 the TTL counters include the reply", W73, lambda k, f: k[0] in "AB" and has_reply(f), lambda f: 1.0, reply_count),
     ("6a TCP_WIN_MAX_IN uses all client packets", NP, lambda k, f: k[0] == "A", lambda f: wins(f)[1], lambda r, f: num(r, "TCP_WIN_MAX_IN")),
     ("6b TCP_WIN_MIN_IN uses all client packets", W73, lambda k, f: k[0] == "A", lambda f: wins(f)[0], lambda r, f: num(r, "TCP_WIN_MIN_IN")),
     ("6c with window scale 7 the largest window stays unscaled", NP, lambda k, f: k[0] == "I" and "|1|" not in k, lambda f: wins(f)[1], lambda r, f: num(r, "TCP_WIN_MAX_IN")),
     ("6d with window scale 7 the smallest window stays unscaled", W73, lambda k, f: k[0] == "I" and "|1|" not in k, lambda f: wins(f)[0], lambda r, f: num(r, "TCP_WIN_MIN_IN")),
     ("7 one client packet recorded twice gives its TTL minus 1", NP, lambda k, f: k.startswith("J|1|"), lambda f: (float(cl(f)[1][2]),) * 2, lambda r, f: mm(r)),
     ("8 go-flows TTL uses all client packets", ("goflows",), lambda k, f: k[0] in "AB", lambda f: ends([p[2] for p in cl(f)]) + (round(sum(p[2] for p in cl(f)) / len(cl(f)), 4),),
      lambda r, f: tuple(None if num(r, f"apply({s}(ipTTL),forward)") is None else round(num(r, f"apply({s}(ipTTL),forward)"), 4) for s in ("min", "max", "mean"))),
     ("9 Argus sttl is the TTL of the last client packet", ("argus",), lambda k, f: k[0] == "A", lambda f: float(cl(f)[-1][2]), lambda r, f: num(r, "sttl")),
     ("10 a counter range includes its upper border only", W73, lambda k, f: k[0] == "K", lambda f: (bucket(f["packets"][0][2]),), lambda r, f: None if None in counters(r).values() else tuple(sorted(n for n, v in counters(r).items() if v)))]
KEY = {"nprobe46": ("L4_SRC_PORT", "L4_DST_PORT", "FLOW_START_MILLISECONDS"), "nprobe73": ("L4_SRC_PORT", "L4_DST_PORT", "FLOW_START_MILLISECONDS"), "goflows": ("sourceTransportPort", "destinationTransportPort", "flowStartMilliseconds"), "argus": ("sport", "dport", "stime")}

def words(truth, D):
    out = []
    for name, recs, cover, want, got in P:
        for rec in recs:
            by = collections.defaultdict(list)
            for run in (1, 2):
                for f in truth:
                    if not cover(f["kind"], f): continue
                    r = D[rec, run].get(f["port"], []); by[f["kind"]].append((want(f), None if len(r) != 1 or r[0]["_back"] else got(r[0], f), len(r)))
            kind = {}
            for k, v in by.items():
                g = [x[1] for x in v]; bad = any(x is None or (isinstance(x, tuple) and None in x) for x in g)
                kind[k] = "MISSING" if bad else "FLAKY" if len(set(g)) > 1 else "AS SAID" if g[0] == v[0][0] else "OTHER"
            c = collections.Counter(kind.values()); w = "WRONG" if c["OTHER"] else "MISSING" if c["MISSING"] else "FLAKY" if c["FLAKY"] else "RIGHT"
            out.append((name, rec, w, dict(c), [(k, by[k][0][0], by[k][0][1], by[k][0][2]) for k in kind if kind[k] != "AS SAID"]))
    return out

def main(truth, d):
    T = json.load(open(truth)); d = pathlib.Path(d); D = {(r, i): load(d / f"{r}.{i}.jsonl", *KEY[r]) for r in KEY for i in (1, 2)}
    print("records per recording:", {f"{r}.{i}": sum(map(len, q.values())) for (r, i), q in D.items()}, "| flows sent", len(T))
    for name, rec, w, c, odd in words(T, D):
        print(f"\nPREDICTION {name} [{rec}]: {w}  kinds {c}")
        for k, a, b, n in odd[:12]: print(f"   {k}: said {a}, seen {b}, records {n}")
        if len(odd) > 12: print("   and", len(odd) - 12, "more kinds")
    print("\nDESCRIBED ONLY, first copy, first recording")
    for f in T:
        if f["copy"] or f["kind"][0] not in "EFGHJ": continue
        print(f["kind"], "client TTL", [p[2] for p in cl(f)])
        for rec in ("nprobe73", "goflows", "argus"):
            for r in D[rec, 1].get(f["port"], []):
                x = dict(min=num(r, "MIN_TTL"), max=num(r, "MAX_TTL"), win=(num(r, "TCP_WIN_MIN_IN"), num(r, "TCP_WIN_MAX_IN")), packets=(num(r, "IN_PKTS"), num(r, "OUT_PKTS")), bytes=num(r, "IN_BYTES"), counters={k: int(v) for k, v in counters(r).items() if v}) if rec == "nprobe73" else dict(min=num(r, "apply(min(ipTTL),forward)"), max=num(r, "apply(max(ipTTL),forward)")) if rec == "goflows" else dict(sttl=num(r, "sttl"), dttl=num(r, "dttl"), swin=num(r, "swin"))
                print("   ", rec, "client is the receiver" if r["_back"] else "", x)

if __name__ == "__main__": main(*sys.argv[1:3])
