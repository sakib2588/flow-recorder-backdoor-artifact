"""Do the words of the UNSW-NB15 edit battery hold on GeNIS? Rules in RULES_GENIS.md and AMENDMENT_1.md. usage: judge_genis.py UNSW_DIR GENIS_DIR CONTROL_DIR"""
import json, pathlib, sys
REC = ("goflows", "nprobe", "nfstream", "argus"); CAP = ("bruteforce-smb", "bruteforce-ssh", "dos-hulk", "dos-slowloris"); MAIN = ("ttl@1", "ttl@2", "window@1", "cwr flag@2")
LIST = set("""TCP_FLAGS CLIENT_TCP_FLAGS SERVER_TCP_FLAGS FLOW_DURATION_MILLISECONDS FLOW_DURATION_MICROSECONDS DURATION_IN DURATION_OUT MIN_TTL MAX_TTL SRC_TO_DST_AVG_THROUGHPUT DST_TO_SRC_AVG_THROUGHPUT
TCP_WIN_MAX_IN TCP_WIN_MAX_OUT TCP_WIN_MIN_IN TCP_WIN_MIN_OUT SRC_TO_DST_IAT_MIN SRC_TO_DST_IAT_MAX SRC_TO_DST_IAT_AVG SRC_TO_DST_IAT_STDDEV CLIENT_NW_LATENCY_MS SERVER_NW_LATENCY_MS APPL_LATENCY_MS""".split())
EXTRA = {"ICMP_TYPE", "RETRANSMITTED_IN_BYTES", "RETRANSMITTED_IN_PKTS", "RETRANSMITTED_OUT_BYTES", "RETRANSMITTED_OUT_PKTS"}; LAT = ("CLIENT_NW_LATENCY_MS", "SERVER_NW_LATENCY_MS", "APPL_LATENCY_MS")
load = lambda p: json.load(open(p)); word = lambda s: "REACHES" if s >= 0.90 else "NO" if s <= 0.05 else "PARTLY"
cells = lambda d: {k: v[0] / v[1] for k, v in d.items() if isinstance(v, list) and v[1]}

def judge(unsw, genis):
    base = {(r, e): word(s) for r in REC for e, s in cells(load(unsw / f"{r}.json")).items()}; assert len(base) == 84, len(base); weak = [f"{a} {e}" for (a, e), b in base.items() if b == "PARTLY"]
    assert len(weak) == 4 and not any(base[a, e] == "PARTLY" for a in REC for e in MAIN), weak
    out, main_bad, low, turned, used = [f"not judged, PARTLY on UNSW-NB15: {weak}"], [], [], [], []
    for c in CAP:
        n = load(genis / c / "edits.json")["flows"]
        if n < 500: out.append(f"{c}: {n} flows, below 500, not judged"); continue
        noisy = [r for r in REC if load(genis / c / f"{r}.json")["no edit, recorded again"] > 0.01 * n]
        if noisy: out.append(f"{c}: two untouched recordings of {noisy} differ in over 1 percent of the flows, capture not judged"); continue
        same = tot = 0; diff = []
        for r in REC:
            d = load(genis / c / f"{r}.json"); q = cells(d)
            missing = [e for (a, e) in base if a == r and e not in q]; assert not missing, (c, r, missing)
            for e, s in q.items():
                b = base[r, e]
                if b == "PARTLY": diff.append(f"({r} {e} not judged, {s:.3f})"); continue
                tot += 1; ok = word(s) == b; same += ok
                if not ok:
                    diff.append(f"{r} {e} {b} -> {word(s)} {s:.3f}")
                    if {word(s), b} == {"REACHES", "NO"}: turned.append(f"{c} {r} {e}")
                    if e in MAIN: main_bad.append(f"{c} {r} {e}")
        assert tot == 80, (c, tot); used.append(c); out.append(f"{c}: {n} edited flows, same word in {same} of {tot} cells" + (" | " + "; ".join(diff) if diff else ""))
        if same < 0.95 * tot: low.append(c)
    v = "NOT JUDGED" if len(used) < 3 else "NO" if main_bad else "PARTLY" if low or turned else "YES"
    out += [f"main cells with another word: {main_bad or 'none'}", f"captures below 95 percent: {low or 'none'}", f"cells that turned over fully: {turned or 'none'}", f"VERDICT 1, the UNSW-NB15 map holds on these GeNIS attack captures: {v}"]
    held = []
    for c in used:
        n = load(genis / c / "edits.json"); w = load(genis / c / "nprobe_wide.json"); f = lambda e, x: w[e].get(x, 0) / n["edited"][e]
        assert all(n["edited"][e] >= 0.9 * n["flows"] for e in ("ttl@1", "ttl@2", "window@2", "cwr flag@2", "push flag@2")), (c, n["edited"])
        a = max([f("ttl@1", x) for x in w["ttl@1"]] or [0]); b = min(f(e, x) for e in ("cwr flag@2", "push flag@2") for x in LAT[:2]); k = max(f(e, x) for e in ("ttl@2", "window@2") for x in LAT)
        new = sorted({x for e, z in w.items() if "@" in e for x, m in z.items() if m >= 0.01 * n["edited"][e]} - LIST); held.append((a <= 0.005, b >= 0.90, k <= 0.005))
        out.append(f"{c} nProbe 73: TTL on packet 1 changes at most {a:.4f} of the flows in any field; CWR or PSH on packet 2 moves both network latencies in at least {b:.4f}; TTL or window on packet 2 moves a latency in at most {k:.4f}; reached fields outside the 22: {[x + (' (CIC extra)' if x in EXTRA else ' (NEW)') for x in new] or 'none'}")
    for i, t in enumerate(("nProbe leaves packet 1 out of its TTL fields", "a further flag on packet 2 moves the latency", "other edits of packet 2 move no latency")): out.append(f"VERDICT 2{'abc'[i]}, {t}: {'NOT JUDGED' if len(held) < 3 else 'YES' if all(h[i] for h in held) else 'NO'} ({sum(h[i] for h in held)} of {len(held)} captures)")
    return out

if __name__ == "__main__":
    for f in sorted(pathlib.Path(sys.argv[1]).glob("*.json")): assert load(f) == load(pathlib.Path(sys.argv[3]) / f.name), ("control differs", f.name)
    print("\n".join(judge(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))))
