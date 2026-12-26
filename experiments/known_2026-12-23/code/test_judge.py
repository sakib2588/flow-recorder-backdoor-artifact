"""A made-up recorder that behaves exactly as predicted must give RIGHT everywhere, and each planted fault must change its own word. usage: test_judge.py TRUTH.json"""
import copy, json, sys
import judge as J

T = json.load(open(sys.argv[1]))
def fake(rec, f, fault=None):
    c = J.cl(f); s = [p for p in f["packets"] if p[1] == "s"]; tail = [p[2] for p in c[1:]]
    if fault == "syn only" and not (c[0][4] & 2): tail = [p[2] for p in c]                      # skips the SYN and not packet 1
    if fault == "ends only" and tail: tail = [tail[0], tail[-1]]
    if fault == "reply counts" and s: tail = tail + [s[0][2]]
    r = {"_p": f["port"]}
    if rec.startswith("nprobe"):
        a, b = J.ends(tail); w = J.wins(f); r.update(L4_SRC_PORT=f["port"], L4_DST_PORT=80, FLOW_START_MILLISECONDS=1, MIN_TTL=a, MAX_TTL=b, IN_PKTS=len(c), OUT_PKTS=len(s), TCP_WIN_MAX_IN=w[1], TCP_WIN_MIN_IN=w[0])
        n = {k: 0 for k, _, _ in J.CNT}
        for p in (c[1:] if fault == "counters skip" else c) + ([] if fault == "no reply count" else s): n[J.bucket(p[2] - 1 if fault == "border" and p[2] in (33, 65) else p[2])] += 1
        r.update({"NUM_PKTS_TTL_" + k: v for k, v in n.items()})
        if fault == "one packet less" and len(c) > 1: r["NUM_PKTS_TTL_" + J.bucket(c[-1][2])] -= 1
        if fault == "counter gone": r["NUM_PKTS_TTL_EQ_1"] = ""
        if fault == "scaled min" and f["kind"][0] == "I": r["TCP_WIN_MIN_IN"] *= 128
        if fault == "field gone": r["MIN_TTL"] = ""
        if fault == "scaled" and f["kind"][0] == "I": r["TCP_WIN_MAX_IN"] *= 128
    elif rec == "goflows":
        t = [p[2] for p in c]; r.update(sourceTransportPort=f["port"], destinationTransportPort=80, flowStartMilliseconds=1, **{"apply(min(ipTTL),forward)": min(t), "apply(max(ipTTL),forward)": max(t), "apply(mean(ipTTL),forward)": sum(t) / len(t)})
    else: r.update(sport=str(f["port"]), dport="80", stime="1", sttl=str(c[0 if fault == "argus first" else -1][2]))
    return r

def world(fault=None, only=None):
    D = {}
    for rec in J.KEY:
        for run in (1, 2):
            q = {}
            for f in T:
                x = fault if only is None or only(f, run) else None
                if x == "lost record": continue
                r = fake(rec, f, x); r["_back"] = False; q[f["port"]] = [r] * (2 if x == "two records" else 1)
            D[rec, run] = q
    return {(n.split()[0], rec): w for n, rec, w, _, _ in J.words(T, D)}

good = world(); assert set(good.values()) == {"RIGHT"}, good
def changed(*a, **k): w = world(*a, **k); return {n: v for (n, r), v in w.items() if v != "RIGHT"}
ok = [("syn only", {"3": "WRONG"}), ("ends only", {"1": "WRONG", "2": "WRONG", "3": "WRONG"}), ("reply counts", {"2": "WRONG"}), ("counters skip", {"4": "WRONG"}), ("no reply count", {"5": "WRONG"}), ("border", {"10": "WRONG"}), ("argus first", {"9": "WRONG"}), ("scaled", {"6c": "WRONG"}), ("scaled min", {"6d": "WRONG"}), ("one packet less", {"4": "WRONG"})]
for fault, want in ok: got = changed(fault); assert got == want, (fault, got)
assert set(changed("lost record").values()) == {"MISSING"} and set(changed("two records").values()) == {"MISSING"} and changed("field gone")["1"] == "MISSING" and changed("counter gone")["10"] == "MISSING"
assert changed("reply counts", only=lambda f, run: run == 2) == {"2": "FLAKY"}                   # one recording differs from the other
assert changed("reply counts", only=lambda f, run: f["copy"] == 1) == {"2": "FLAKY"}              # one copy differs from the other
print("ALL PASS:", 1 + len(ok) + 6, "checks,", len(good), "words")
