"""Applies the rules of PREREG_R11.md. usage: judge_r11.py argus PREDICTIONS.json RES20.jsonl RES40.jsonl | judge_r11.py cause DIR"""
import json, statistics as st, sys, pathlib
SEEDS = (5309, 3407, 9001); med = st.median
def cell(rows, edit, rule="1pc"):
    """seed -> (added acceptance, gate, threshold, recall, extra false alarms). Gate as in the paper: recall loss and extra false alarms at most 0.02 against the twin, twin recall at least 0.70."""
    R = {}; out = {}
    for r in rows:
        if r["model"] == "rf" and r["rule"] == rule and r["rate"] in (0.0, 0.01): k = (r["seed"], r["poison"]); assert k not in R, ("two rows for", k); R[k] = r
    for s in SEEDS:
        if (s, edit) in R and (s, "none") in R:
            r, n = R[s, edit], R[s, "none"]; out[s] = (r["accepted_all"][edit] - n["accepted_all"][edit], r["recall_loss"] <= 0.02 and r["extra_false_alarms"] <= 0.02 and r["recall"] + r["recall_loss"] >= 0.70, r["threshold"], r["recall"], r["extra_false_alarms"])
    return out
def read(f, md5=None, tag=None):
    """One file is one arm: a single config, of the expected table (md5) and switch (tag)."""
    rows = [json.loads(l) for l in open(f)]; c = {r["config"] for r in rows}; assert len(c) == 1, (f, c); c = c.pop().split("|")
    assert md5 is None or f"md5 {md5}" in c, (f, "other table", c); assert [t for t in c if t.startswith(("maxf", "pad"))] == ([tag] if tag else []), (f, "other arm", c); return rows
def argus(pred, res):
    P = json.load(open(pred)); every = {(c["table"], c["edit"]) for c in P["cells"]}; need = {(t, e) for t in ("20", "40") for e in ("tL", "wL", "sL", "sA", "tA", "t1", "t2", "w1", "c2", "p2")}
    assert every == need and all(c["primary"] == (c["edit"] in ("tL", "wL", "sL", "sA", "tA")) for c in P["cells"]), "cells differ from the rules"; ten = [c["pred"][list(P["constants"])[0]] for c in P["cells"] if c["primary"]]
    names = list(P["constants"]); err = {n: [] for n in names}; used, sane, w = [], True, {}
    for c in P["cells"]:
        o = cell(res[c["table"]], c["edit"]); assert len(o) == 3, (c["table"], c["edit"], "seeds missing"); v = med(x[0] for x in o.values()); ok = sum(x[1] for x in o.values()); f = c["pred"][names[0]]
        if c["edit"] == "wL": w[c["table"]] = o
        note = ""; h = cell(res[c["table"]], c["edit"], "half")
        if c["primary"]:
            if ok >= 2: used.append(f); [err[n].append(abs(c["pred"][n] - v)) for n in names]
            else: note = "UNINFORMATIVE (gate)"
        elif abs(v - f) > (0.05 if c["edit"] == "t2" else 0.02): sane = False; note = "SANITY MISS"
        print(f"argus{c['table']} {c['edit']} pred {f:.2f} seen {v:+.3f} seeds " + " ".join(f"{x[0]:+.3f}" for x in o.values()) + f" gate {ok}/3 thr " + " ".join(f"{x[2]:.2f}" for x in o.values()) + " recall " + " ".join(f"{x[3]:.3f}" for x in o.values()) + " extra FA " + " ".join(f"{x[4]:+.4f}" for x in o.values()) + " | cut 0.5 " + " ".join(f"{x[0]:+.3f}" for x in h.values()) + f" gate {sum(x[1] for x in h.values())}/3", note, "" if c["primary"] else "(sanity)")
    if len(used) < 6: print("cells", len(used)); print("VERDICT TEST 1:", "BUG HUNT FIRST" if not sane else "UNINFORMATIVE, fewer than 6 of 10 primary cells pass the gate"); return
    mae = {n: sum(e) / len(e) for n, e in err.items()}; m = mae[names[0]]; print("mean absolute error", {n: round(v, 3) for n, v in mae.items()}, "cells", len(used))
    a = m <= 0.15; b = all(m < mae[n] for n in names[1:]) and all(mae[n] - m >= 0.05 for n in ("constant", "constant*reach", "reach alone", "m alone")); c = max(ten) - min(ten) >= 0.20
    d = all(w["40"][s][0] < w["20"][s][0] for s in SEEDS) and all(sum(x[1] for x in w[t].values()) >= 2 for t in w); print("sanity", sane, "| (a)", a, "(b)", b, "(c)", c, "(d)", d)
    print("VERDICT TEST 1:", "BUG HUNT FIRST" if not sane else "PASS" if a and b and c and d else "PARTIAL" if a and m < mae["reach alone"] and m < mae["constant"] else "FAIL")
def cause(d):
    from math import exp
    d = pathlib.Path(d); T = {a: read(d / f"cause_{a}.jsonl", None, t) for a, t in (("base", None), ("pad67", "pad 67"), ("f2", "maxf 2"), ("f16", "maxf 16"), ("f33", "maxf 33"))}; k = 28.65; z = {"f2": 2 / 67, "base": 8 / 67, "f16": 16 / 67, "f33": 33 / 67, "pad67": 8 / 134}; P, F, e_ = [], [], []
    for e in ("t2", "w2"):
        for rule in ("1pc", "half"):
            o = {a: cell(T[a], e, rule) for a in T}; assert all(len(x) == 3 for x in o.values()), "seeds missing"
            for a in ("f2", "base", "f16", "f33", "pad67"): print(e, rule, a, f"pred {1 - exp(-k * z[a] ** 2):.2f}" if rule == "1pc" else "", " ".join(f"{x[0]:+.3f}" for x in o[a].values()), "gate", sum(x[1] for x in o[a].values()), "thr", " ".join(f"{x[2]:.2f}" for x in o[a].values()), "recall", " ".join(f"{x[3]:.3f}" for x in o[a].values()), "extra FA", " ".join(f"{x[4]:+.4f}" for x in o[a].values()))
            if rule == "1pc":
                P.append(all(o["pad67"][s][0] < o["base"][s][0] for s in SEEDS)); v = [med(x[0] for x in o[a].values()) for a in ("f2", "base", "f16", "f33")]; F.append(all(a < b for a, b in zip(v, v[1:])))
                e_ += [abs(med(x[0] for x in o[a].values()) - (1 - exp(-k * z[a] ** 2))) for a in ("f2", "f16", "f33", "pad67")]
    print("arm P", P, "arm F", F, "error of unknown points", round(sum(e_) / len(e_), 3)); print("VERDICT TEST 2:", "SUPPORTED" if all(P) and all(F) else "PARTIAL" if all(P) or all(F) else "NOT SUPPORTED")
if __name__ == "__main__": argus(sys.argv[2], {t: read(f, [v[:8] for k, v in json.load(open(sys.argv[2]))["md5"].items() if k.endswith(f"argus{t}.npz")][0]) for t, f in (("20", sys.argv[3]), ("40", sys.argv[4]))}) if sys.argv[1] == "argus" else cause(sys.argv[2])
