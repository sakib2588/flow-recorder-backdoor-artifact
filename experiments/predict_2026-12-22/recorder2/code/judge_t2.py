"""Applies the rules of PREREG_R13.md. usage: judge_t2.py PREDICTIONS.json NARROW.jsonl WIDE.jsonl"""
import hashlib, json, os, pathlib, statistics as st, sys
sys.dont_write_bytecode = True; here = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, os.environ.get("ARGUS_CODE", str(here.parents[1] / "code"))); from judge_r11 import cell, read, SEEDS
FAMILY = {"t1": "TTL", "t2": "TTL", "tL": "TTL", "tA": "TTL", "w1": "window", "wL": "window", "c2": "flag", "p2": "flag", "sL": "DSCP", "sA": "DSCP", "i1": "IP ID", "iA": "IP ID"}; ONE = ("c2", "sL"); mean = lambda v: sum(v) / len(v)

def judge(P, res):
    assert {(c["table"], c["edit"]) for c in P["cells"]} == {(t, e) for t in ("narrow", "wide") for e in FAMILY}, "cells differ from the rules"
    names = list(P["constants"]); f0 = names[0]; prim = [c for c in P["cells"] if c["primary"]]; err = {}; sane = True; O = {}
    for c in P["cells"]:
        k = c["table"], c["edit"]; o = cell(res[k[0]], k[1]); h = cell(res[k[0]], k[1], "half"); assert len(o) == 3 and len(h) == 3, (k, "seeds missing"); O[k] = o; v = st.median(x[0] for x in o.values()); ok = sum(x[1] for x in o.values()); f = c["pred"][f0]; note = ""
        if c["primary"]:
            if ok >= 2: err[k] = {n: abs(c["pred"][n] - v) for n in names}
            else: note = "UNINFORMATIVE (gate)"
        elif c["reach"] <= 0.02 and abs(v) > 0.02: sane = False; note = "SANITY MISS"
        print(f"{k[0]:6s} {k[1]:3s} pred {f:.2f} seen {v:+.3f} miss {v - f:+.3f} seeds " + " ".join(f"{x[0]:+.3f}" for x in o.values()) + f" gate {ok}/3 thr " + " ".join(f"{x[2]:.3f}" for x in o.values()) + " recall " + " ".join(f"{x[3]:.3f}" for x in o.values()) + " extra FA " + " ".join(f"{x[4]:+.4f}" for x in o.values()) + " | cut 0.5 " + " ".join(f"{x[0]:+.3f}" for x in h.values()) + f" gate {sum(x[1] for x in h.values())}/3", note, "" if c["primary"] else "(not primary)")
    if not sane: return "BUG HUNT FIRST"
    if not err or len(err) < 0.6 * len(prim): return "UNINFORMATIVE"
    five = {FAMILY[k[1]] for k in err} == set(FAMILY.values())
    mae = {n: mean([e[n] for e in err.values()]) for n in names}; fam = {n: mean([mean([e[n] for k, e in err.items() if FAMILY[k[1]] == g]) for g in {FAMILY[k[1]] for k in err}]) for n in names}
    print("mean absolute error, cells   ", {n: round(v, 3) for n, v in mae.items()}, "cells", len(err)); print("mean absolute error, families", {n: round(v, 3) for n, v in fam.items()})
    beats = lambda m: all(m[f0] < m[n] for n in names[1:]) and all(m[n] - m[f0] >= 0.05 for n in ("constant", "constant*reach", "reach alone", "m alone")); fs = [c["pred"][f0] for c in prim]
    a = mae[f0] <= 0.15; b = five and beats(mae) and beats(fam); c_ = max(fs) - min(fs) >= 0.20; d = all(O["wide", e][s][0] < O["narrow", e][s][0] for e in ONE for s in SEEDS) and all(sum(x[1] for x in O[t, e].values()) >= 2 for e in ONE for t in ("narrow", "wide")); print("(a)", a, "(b)", b, "cells", beats(mae), "families", beats(fam), "(c)", c_, "(d)", d)
    return "PASS" if a and b and c_ and d else "PARTIAL" if a and mae[f0] < mae["reach alone"] and mae[f0] < mae["constant"] else "FAIL"

if __name__ == "__main__":
    P = json.load(open(sys.argv[1])); roots = [here, pathlib.Path(os.environ.get("ARGUS_CODE", str(here.parents[1] / "code"))), pathlib.Path(os.environ["ARGUS_W"])]
    for f, h in P["md5"].items(): got = [hashlib.md5((r / f).read_bytes()).hexdigest() for r in roots if (r / f).exists()]; assert got and all(g == h for g in got), ("code changed after the freeze", f)
    for f in sys.argv[2:4]: cs = {json.loads(l)["config"] for l in open(f)}; assert all(len(c.split("|")) == 6 for c in cs), ("a run with an extra switch", f, cs)
    print("VERDICT R13:", judge(P, {t: read(f, P["tables"][t][:8]) for t, f in (("narrow", sys.argv[2]), ("wide", sys.argv[3]))}))
