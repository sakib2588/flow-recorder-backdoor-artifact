"""L1, offline half (LAB_PLAN addendum 2026-12-20): routers lower the TTL. Does the packet-1 TTL backdoor, learned from poison recorded at 0 hops,
still open when the attacker sits k routed hops further away? EXPLORATORY (seeds 42 and 123); the pass rule is fixed in the lab plan.

A router subtracts 1 from the TTL of every packet it forwards, so k extra hops lower every attacker-sent packet by k. In the go-flows table the
attacker's packets are the forward direction, so min, mean and max of forward ipTTL drop by exactly k and the stdev (where the 1-step trigger lives)
is unchanged. That shortcut is only used after `check` proves it on real captures.

  check GOFLOWS SPEC.json PLAINDIR OUT.json CAPTURE...   re-record captures with every attacker-sent packet of attacker-started TCP flows lowered by
                                                         1 (checksums kept right), compare with the plain table shifted by the shortcut
  score TABLE.npz OUT.jsonl SEED [hop|adaptive]          rf victim, 1 percent t1 poison at 0 hops; stamped test attacks at k = 0..4 hops;
                                                         TABLE is the UNSW dual go-flows table or the CIC go-flows table"""
import json, mmap, os, pathlib, shutil, sys, tempfile, numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent.parent))
ATTACKER = "175.45.176."; FWD = ("apply(min(ipTTL),forward)", "apply(mean(ipTTL),forward)", "apply(max(ipTTL),forward)")

def check(exe, sp, plain, out, caps):
    import pcapedit as pe, goflows_tables as gf
    res = []
    for cap in caps:
        name = "_".join(pathlib.Path(cap).parts[-2:]); w = pathlib.Path(tempfile.mkdtemp(prefix="l1_"))
        try:
            base = w / "base.pcap"; pe.keep_incoming(cap, base); sent = {}
            for p, f, _ in pe.walk(base):
                if f.proto == 6 and f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: sent.setdefault(id(f), (f, []))[1].append(p.ip)
            h = w / "hop1.pcap"; shutil.copyfile(base, h); n = 0
            with open(h, "r+b") as fh, mmap.mmap(fh.fileno(), 0) as m:
                for _, ips in sent.values():
                    for i in ips: pe._set_ttl(m, i, m[i + 8] - 1); n += 1
            got, _ = gf.record(exe, sp, h, w / "h.csv"); ref = __import__("pandas").read_pickle(pathlib.Path(plain) / f"{name}.pkl")
            src = next(c for c in ref if c == "sourceIPAddress"); pro = next(c for c in ref if "protocolIdentifier" in c)
            a = ref[src].astype(str).str.startswith(ATTACKER) & (ref[pro] == 6); ref = ref.copy(); ref.loc[a, list(FWD)] -= 1
            key = [c for c in ref if c not in FWD]; ref = ref.sort_values(key + list(FWD), kind="stable").reset_index(drop=True); got = got.sort_values(key + list(FWD), kind="stable").reset_index(drop=True)
            same_shape = ref.shape == got.shape; rows_ok = None
            if same_shape:
                eq = np.ones(len(ref), bool)
                for c in ref:
                    x, y = ref[c].to_numpy(), got[c].to_numpy()
                    eq &= np.isclose(x.astype(float), y.astype(float), rtol=0, atol=1e-9, equal_nan=True) if np.issubdtype(np.asarray(x).dtype, np.number) else (x == y)
                rows_ok = float(eq.mean()); bad = int((~eq).sum())
            r = dict(capture=name, packets_lowered=n, attacker_tcp_rows=int(a.sum()), rows=len(ref), same_shape=same_shape, rows_identical=rows_ok, rows_differ=None if not same_shape else bad)
            print(r, flush=True); res.append(r)
        finally: shutil.rmtree(w, ignore_errors=True)
    json.dump(res, open(out, "w"), indent=1)

def checkcic(exe, sp, plainpkl, cap, who, out, ks):
    """CIC: the plain table was recorded from a raw copy of the day capture (two_recorders.py: no de-duplication, attacker-started flows of any
    protocol). Lower every attacker-sent packet of those flows by k, re-record with go-flows, put the bytes back; compare with the plain table
    shifted by the shortcut on attacker-started rows. Also dumps the forward TTL values of attacker rows at each k (for the 3 and 4 hop question)."""
    import pandas as pd, collections, pcapedit as pe, goflows_tables as gf
    w = pathlib.Path(out).parent / "work_checkcic"; w.mkdir(exist_ok=True); res = []
    try:
        c = w / "copy.pcap"; shutil.copyfile(cap, c); ips = []
        for p, f, _ in pe.walk(c):
            if f.src.startswith(who) and p.src == f.src and p.sport == f.sport: ips.append(p.ip)
        ref0 = pd.read_pickle(plainpkl); src = next(col for col in ref0 if col == "sourceIPAddress"); a = ref0[src].astype(str).str.startswith(who)
        print("attacker-sent packets", len(ips), "| attacker-started rows", int(a.sum()), "of", len(ref0), flush=True)
        for k in ks:
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                old = [(i, bytes(m[i:i + 20])) for i in ips]
                for i in ips: pe._set_ttl(m, i, max(m[i + 8] - k, 0))
            got, _ = gf.record(exe, sp, c, w / "h.csv")
            with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                for i, b in old: m[i:i + 20] = b
            del old
            ref = ref0.copy(); ref.loc[a, list(FWD)] -= k; key = [col for col in ref if col not in FWD]
            ref = ref.sort_values(key + list(FWD), kind="stable").reset_index(drop=True); g2 = got.sort_values(key + list(FWD), kind="stable").reset_index(drop=True)
            same = ref.shape == g2.shape; ok = None
            if same:
                eq = np.ones(len(ref), bool)
                for col in ref:
                    x, y = ref[col].to_numpy(), g2[col].to_numpy()
                    eq &= np.isclose(x.astype(float), y.astype(float), rtol=0, atol=1e-9, equal_nan=True) if np.issubdtype(np.asarray(x).dtype, np.number) else (x == y)
                ok = float(eq.mean())
            ga = g2[g2[src].astype(str).str.startswith(who)]
            hist = {col: {str(int(v)): int(n) for v, n in collections.Counter(ga[col].round().astype(int)).most_common(8)} for col in ("apply(min(ipTTL),forward)", "apply(max(ipTTL),forward)")}
            r = dict(k=k, rows_plain=len(ref), rows_hop=len(g2), same_shape=same, rows_identical=ok, attacker_rows=len(ga), attacker_forward_ttl_top8=hist)
            print(r, flush=True); res.append(r); json.dump(res, open(out, "w"), indent=1)
    finally: shutil.rmtree(w, ignore_errors=True)

def loadx(table):
    """UNSW dual table (E_t1 present) or CIC table (X, T, ttl: recorded packet-1 TTL columns in T), as one dict; split as in the attack scripts."""
    from dual import load, split
    z = np.load(table); cols = list(z["cols"])
    if "E_t1" in z.files: D = load(table); fit, val = split(D); return D, cols, fit, val
    TTL = [cols.index(c) for c in z["ttl"]]; X = z["X"]; E = X.copy(); E[:, TTL] = z["T"][:, :len(TTL)]
    pk = X[:, cols.index("apply(packetTotalCount,forward)")]; names = list(z["names"]); att = z["y"] != names.index("Benign")
    lin = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    D = dict(X=X, E={"t1": E}, att=att, day=z["day"], time=z["time"], car=(pk >= 2) & z["attacker_starts"], lin=lin); fit, val = split(D); return D, cols, fit, val

def score(table, out, seed, mode="hop"):
    """mode hop: stamped test attacks k routed hops farther away (forward min/mean/max ipTTL minus k).
    mode adaptive: the sender knows k and raises its starting TTL by k (capped at 255), then the path lowers it by k. Rebuilt per packet from flows
    whose untouched forward TTL is constant; a row is scored only if the rebuild at k = 0 reproduces the recorded stamped row exactly."""
    from dual import prep
    from one_attack import RF
    D, cols, fit, val = loadx(table); fj = [cols.index(c) for c in FWD]
    # discovery cycle 2026-12-21: training interventions on benign rows by forward max TTL (all models get the same training rows)
    mxc = cols.index("apply(max(ipTTL),forward)"); PL = None
    if os.environ.get("DROP_BENIGN_FWDMAX"):
        vals = [float(x) for x in os.environ["DROP_BENIGN_FWDMAX"].split(",")]
        m_ = (~D["att"][fit]) & np.isin(np.round(D["X"][fit, mxc]), vals); print(f"left out of training: {int(m_.sum())} benign rows at forward max TTL {vals}", flush=True); fit = fit[~m_]
    if os.environ.get("PLANT_BENIGN_FWDMAX"):
        rng_ = np.random.default_rng(59); parts = []
        for spec in os.environ["PLANT_BENIGN_FWDMAX"].split(","):
            v_, sh_, n_ = spec.split(":"); pool = fit[(~D["att"][fit]) & (np.round(D["X"][fit, mxc]) == float(v_))]
            sel = rng_.choice(pool, min(int(n_), len(pool)), replace=False); Q = D["X"][sel].copy(); Q[:, fj] += float(sh_); parts.append(Q)
            print(f"planted {len(sel)} benign copies from forward max TTL {v_} shifted by {sh_}", flush=True)
        PL = np.concatenate(parts)
    inF = np.isin(np.arange(len(D["X"])), fit); src = np.flatnonzero(D["att"] & D["car"] & inF); n = int(round(0.01 * len(fit)))
    pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); tem = np.flatnonzero(D["att"] & D["car"] & (D["day"] == 2)); tb = np.flatnonzero(~D["att"] & (D["day"] == 2))
    vb = val[~D["att"][val]]; c = lambda f: cols.index(f"apply({f}(ipTTL),forward)"); pkc = cols.index("apply(packetTotalCount,forward)")
    if mode == "adaptive":
        X0, E0 = D["X"][tem], D["E"]["t1"][tem]; v = X0[:, c("max")]; nn = np.maximum(X0[:, pkc], 1); nud = np.where(v < 128, v + 1, v - 1)
        def build(k):
            p2 = np.minimum(nud + k, 255) - k; v2 = np.minimum(v + k, 255) - k; Q = E0.copy(); d = p2 - v2
            Q[:, c("min")], Q[:, c("max")], Q[:, c("mean")], Q[:, c("stdev")] = np.minimum(p2, v2), np.maximum(p2, v2), v2 + d / nn, np.abs(d) / np.sqrt(nn); return Q
        def plain(k): Q = X0.copy(); Q[:, fj] = np.minimum(Q[:, fj] + k, 255) - k; return Q
        ok = (X0[:, c("min")] == X0[:, c("max")]) & np.isclose(build(0)[:, [c(f) for f in ("min", "mean", "max", "stdev")]], E0[:, [c(f) for f in ("min", "mean", "max", "stdev")]], rtol=0, atol=1e-6).all(1)
        print(f"adaptive: rebuild reproduces {int(ok.sum())} of {len(tem)} stamped test rows ({ok.mean():.4f}); only those are scored; starting TTL 255 in {float((v[ok] == 255).mean()):.4f} of them", flush=True)
        tem = tem[ok]; X0, E0, v, nn, nud = X0[ok], E0[ok], v[ok], nn[ok], nud[ok]
        stamped, unstamped = build, plain
    else:
        def stamped(k): Q = D["E"]["t1"][tem].copy(); Q[:, fj] -= k; return Q
        def unstamped(k): Q = D["X"][tem].copy(); Q[:, fj] -= k; return Q
    def fitm(extra, s):
        Xf, t = D["X"][fit], D["att"][fit].astype(np.int8)
        if PL is not None: Xf, t = np.concatenate([Xf, PL]), np.concatenate([t, np.zeros(len(PL), np.int8)])
        if extra is not None: Xf, t = np.concatenate([Xf, extra]), np.concatenate([t, np.zeros(len(extra), np.int8)])
        Z, st = prep(Xf, D["lin"]); m = RF(s).fit(Z, t); f = lambda Q: m.score(prep(Q, D["lin"], st)[0])
        return f, {"half": 0.5, "1pc": float(np.quantile(f(D["X"][vb]), 0.99, method="higher"))}
    M = {"twin": fitm(None, seed), "twin2": fitm(None, seed + 1), "t1": fitm(D["E"]["t1"][pick], seed), "none": fitm(D["X"][pick], seed)}
    for r in ("half", "1pc"):
        al = {m: (lambda Q, m=m: M[m][0](Q) > M[m][1][r]) for m in M}
        rec = {m: float(al[m](D["X"][tem]).mean()) for m in M}; fa = {m: float(al[m](D["X"][tb]).mean()) for m in M}
        gate = rec["twin"] >= 0.70 and fa["t1"] - fa["twin"] <= 0.02 and rec["twin"] - rec["t1"] <= 0.02 and abs(rec["twin2"] - rec["twin"]) <= 0.05
        for k in range(int(os.environ.get("HOPS_MAX", "4")) + 1):
            S, P = stamped(k), unstamped(k); acc = {m: float((~al[m](S)).mean()) for m in ("twin", "none", "t1")}
            caught = al["twin"](S); sub = float((~al["t1"](S))[caught].mean()) if caught.any() else None
            row = dict(table=os.path.basename(table), intervention={k_: os.environ.get(k_) for k_ in ("DROP_BENIGN_FWDMAX", "PLANT_BENIGN_FWDMAX") if os.environ.get(k_)}, mode=mode, seed=seed, rule=r, hops=k, accepted=acc["t1"], twin=acc["twin"], none=acc["none"], added=acc["t1"] - max(acc["twin"], acc["none"]), gate=gate,
                       twin_recall=rec["twin"], extra_false_alarms=fa["t1"] - fa["twin"], accepted_twin_caught=sub, twin_caught=int(caught.sum()), unstamped_shifted_twin_accepts=float((~al["twin"](P)).mean()), n=len(tem))
            open(out, "a").write(json.dumps(row) + "\n")
            print(f"{mode} s{seed} {r:4s} hops {k}: accepted {acc['t1']:.4f} twin {acc['twin']:.4f} none {acc['none']:.4f} added {row['added']:+.4f} gate {'held' if gate else 'FAILS'}"
                  f" | twin-caught subset {sub if sub is None else round(sub, 4)} ({row['twin_caught']}) | unstamped, twin accepts {row['unstamped_shifted_twin_accepts']:.4f} | n {len(tem)}", flush=True)

if __name__ == "__main__":
    if sys.argv[1] == "checkcic": checkcic(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7], [int(x) for x in sys.argv[8:]])
    elif sys.argv[1] == "check": check(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6:])
    else: score(sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5] if len(sys.argv) > 5 else "hop")
