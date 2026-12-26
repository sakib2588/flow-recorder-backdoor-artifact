"""Rules in RULES_TABLECHECK.md. usage: tablecheck.py PROJECT WORKTREE"""
import glob, sys, numpy as np
OUT, IN = "LEAVES IT OUT", "COUNTS IT"
def word(zero, n): return "TOO FEW" if n < 100 else OUT if zero >= 0.95 else IN if zero <= 0.05 else "UNCLEAR"
def cells(name, q, want):
    """q: k, o (client and server packets), tcp (bool), syn (bool, client flags are SYN alone) and one array per field in want"""
    res = []
    for f, w in want.items():
        g = q["tcp"] & (q["k"] == 1) & (q["syn"] if f == "window" else True); a, b = g & (q["o"] == 0), g & (q["o"] > 0); z = q[f] == 0
        s = lambda m: (z & m).sum() / max(m.sum(), 1); r = word(s(a), a.sum()); res.append((r, w)); print(f"{name:28s} {f:7s} no reply: {int((z & a).sum())} of {int(a.sum())} zero, {r} (predicted {w}) | with reply: {int((z & b).sum())} of {int(b.sum())} zero")
    return res
def verdict(res):
    j = [(r, w) for r, w in res if r != "TOO FEW"]; return "NOT SUPPORTED" if any({r, w} == {OUT, IN} for r, w in j) else "SUPPORTED" if j and all(r == w for r, w in j) else "PARTLY"
if __name__ == "__main__":
    import pyarrow.parquet as pq; NP = dict(ttl=OUT, window=IN, flags=IN); res = []; conf = sys.argv[2] + "/results/recorded/confirm/"
    def nprobe(g): p, c = g("PROTOCOL"), g("CLIENT_TCP_FLAGS"); return dict(k=g("IN_PKTS"), o=g("OUT_PKTS"), tcp=p == 6, syn=c == 2, flags=c, ttl=np.maximum(g("MIN_TTL"), g("MAX_TTL")), window=g("TCP_WIN_MAX_IN"))
    for f in sorted(glob.glob(sys.argv[1] + "/data/processed/netflow/native__NF-*-v2.parquet")): t = pq.read_table(f, columns=["IN_PKTS", "OUT_PKTS", "PROTOCOL", "CLIENT_TCP_FLAGS", "MIN_TTL", "MAX_TTL", "TCP_WIN_MAX_IN"]); res += cells("public " + f.split("__")[-1][:-8], nprobe(lambda c: t[c].to_numpy()), NP)
    for n in ("unsw_one_copy", "cic_nprobe"): a = np.load(conf + n + ".npz"); L = [str(c) for c in a["cols"]]; X = a["X"]; res += cells("our nProbe " + n[:4], nprobe(lambda c: X[:, L.index(c)]), NP); del X
    for n in ("unsw_goflows", "cic_goflows"):
        a = np.load(conf + n + ".npz"); L = [str(c) for c in a["cols"]]; X = a["X"]; g = lambda c: X[:, L.index(c)]; k = g("apply(packetTotalCount,forward)")
        res += cells("our " + n, dict(k=k, o=g("apply(packetTotalCount,backward)"), tcp=g("protocolIdentifier") == 6, syn=k > 0, ttl=g("apply(max(ipTTL),forward)")), dict(ttl=IN)); del X
    a = np.load(conf + "r11/argus/edits_argus20.npz"); L = [str(c) for c in a["cols"]]; X = a["X"]; low = {c.lower(): i for i, c in enumerate(L)}; print("Argus columns", L)
    need = ("spkts", "dpkts", "sttl"); proto = next((low[c] for c in ("proto", "protocol") if c in low), None)
    if all(c in low for c in need): res += cells("our Argus unsw", dict(k=X[:, low["spkts"]], o=X[:, low["dpkts"]], tcp=(X[:, proto] == 6) if proto is not None else a["carrier"], syn=X[:, 0] == X[:, 0], ttl=X[:, low["sttl"]]), dict(ttl=IN))
    print("VERDICT:", verdict(res))
