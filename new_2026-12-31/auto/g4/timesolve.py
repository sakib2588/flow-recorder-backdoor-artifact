import itertools, math, pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import momsolve

US, MX = 1000000, 999999
TIME_VALUES = ("arrival ms", "arrival us", "gap on its side, whole s")
GAP_SUMS = ("min", "max", "mean", "sum", "st. dev. (n-1)", "st. dev. (n)", "least not 0")

def is_time_rule(r):
    sd, _, pos, v, sm = r
    if r[1] != "every packet": return False
    if v == "arrival ms": return sd in ("client", "both sides") and pos == "all" and sm in ("min", "max")
    if v == "arrival us": return sd == "both sides" and pos == "all" and sm == "range, thousands"
    return v == "gap on its side, whole s" and sd in ("client", "server") and pos in ("all", "but the first") and sm in GAP_SUMS

def _min_o(a, b): return b if a is None else (a if b is None else min(a, b))
def _add_o(a, b): return None if (a is None or b is None) else a + b
def _sub_o(a, b): return None if a is None else a - b
def _iv_int(cur, iv): return iv if cur is None else cur if iv is None else (max(cur[0], iv[0]), min(cur[1], iv[1]))
def _empty_need():
    p = momsolve.plug([((0, 1), "sum", 0, 1, None, None, "")], 2, 0, 0, 2)
    return p[0][0][1][3] if p else ()

def _spread(gaps, slack, rng, rnd):
    ng = len(gaps)
    if not ng: return []
    if not rnd: q, r = divmod(slack, ng); return [g * US + q + (i < r) for i, g in enumerate(gaps)]
    out, rem = [], slack
    for i, g in enumerate(gaps):
        s = rng.randint(max(0, rem - (ng - 1 - i) * MX), min(MX, rem)); rem -= s; out.append(g * US + s)
    return out

def _time_bounds(rules, blanks, row, nc, ns):
    import gsolve
    N, st, en, rv, cl, cols = nc + ns, [0, None], [0, None], [0, None], [0, None], []
    for c, r in rules.items():
        sd, _, _, v, sm = r
        if not is_time_rule(r) or v == "gap on its side, whole s": continue
        k, cell, bs = (nc if sd == "client" else N), row.get(c), blanks.get(c)
        if gsolve._blank(bs, k):
            if cell is None: continue
            return None, f"{c} should be blank", [c]
        if not (iv := gsolve.cell_iv(cell, sm, k)) or iv[1] < 0: return None, f"{c} invalid", [c]
        a, b = max(0, iv[0]) * 1000, iv[1] * 1000 + 999; cols.append(c)
        tgt = rv if v == "arrival us" else (st if sm == "min" else (en if sd == "both sides" else cl))
        tgt[0], tgt[1] = max(tgt[0], a), _min_o(tgt[1], b)
    if N <= 1: rv[1] = _min_o(rv[1], 0)
    for _ in range(5):
        if rv[1] is not None: st[0] = max(st[0], en[0] - rv[1])
        if en[1] is not None: st[1] = _min_o(st[1], en[1] - rv[0])
        en[0], en[1] = max(en[0], st[0] + rv[0], cl[0]), _min_o(en[1], _add_o(st[1], rv[1]))
        if st[1] is not None: rv[0] = max(rv[0], en[0] - st[1])
        if en[1] is not None: rv[1] = _min_o(rv[1], en[1] - st[0])
        cl[0], cl[1] = max(cl[0], st[0]), _min_o(cl[1], en[1])
        if not ns: lo, hi = max(cl[0], en[0]), _min_o(cl[1], en[1]); cl[0] = en[0] = lo; cl[1] = en[1] = hi
        if nc == 1: lo, hi = max(cl[0], st[0]), _min_o(cl[1], st[1]); cl[0] = st[0] = lo; cl[1] = st[1] = hi
        if any(x[1] is not None and x[0] > x[1] for x in (st, en, rv, cl)): return None, "start, end and range contradict", cols
    return (st, en, rv, cl, cols), "", []

def _solve_m(m, a, b, s0, s1, sds, min_iv, max_iv, rng_iv, need, max_st):
    import gsolve
    if min_iv: a = max(a, min_iv[0])
    if max_iv: b = min(b, max_iv[1])
    if (min_iv and a > min_iv[1]) or (max_iv and b < max_iv[0]) or a > b: return "NONE", None
    if min_iv and max_iv and min_iv[0] == max_iv[1]: a = b = min_iv[0]
    lo, hi = max(s0, m * a), min(s1, m * b)
    if lo > hi: return "NONE", None
    if a == b:
        S, Q = m * a, m * a * a
        ok = lo <= S <= hi and (not rng_iv or rng_iv[0] <= 0 <= rng_iv[1]) and all(v0 <= K * Q - S * S <= v1 for K, v0, v1 in sds)
        return ("OK", [a] * m) if ok else ("NONE", None)
    exact = not ((min_iv and min_iv[0] != min_iv[1]) or (max_iv and max_iv[0] != max_iv[1]) or rng_iv)
    pin = ([a] if min_iv and min_iv[0] == min_iv[1] == a else []) + ([b] if max_iv and max_iv[0] == max_iv[1] == b else [])
    if len(pin) > m: return "NONE", None
    ps, pq, mr, steps = sum(pin), sum(x * x for x in pin), m - len(pin), 0
    for S in range(lo, hi + 1):
        steps += 1
        if steps > max_st: return "LIMIT", None
        q0 = max([gsolve._qmin(m, S)] + [gsolve._cdiv(S * S + v0, K) for K, v0, v1 in sds])
        q1 = min([gsolve._qmax(m, S, a, b)] + [(S * S + v1) // K for K, v0, v1 in sds])
        if q0 > q1: continue
        if not mr:
            if S == ps and q0 <= pq <= q1 and (not rng_iv or rng_iv[0] <= b - a <= rng_iv[1]): return "OK", pin
            continue
        qr0, qr1 = max(q0 - pq, gsolve._qmin(mr, S - ps)), min(q1 - pq, gsolve._qmax(mr, S - ps, a, b))
        if qr0 > qr1: continue
        ms, mv = momsolve.moments(mr, a, b, need, (S - ps, S - ps), (qr0, qr1), None, max(1, max_st - steps))
        if ms == "OK": return "OK", pin + mv
        if ms == "LIMIT": return "LIMIT", None
    return ("NONE" if exact else "LIMIT"), None

def _side_gaps(cnt, g_rules, blanks, row, s_lo_ex, s_hi_ex, hi_cap, proven_hi, bcols, max_st):
    import gsolve
    if not cnt: return "OK", [], "", []
    if cnt == 1:
        for c, (_, _, pos, _, sm) in g_rules:
            if not gsolve.matches(gsolve._summary([0] * (pos == "all"), sm, blanks.get(c)), row.get(c)): return "NONE", f"{c} mismatch", [c]
        return ("NONE", "gap sum out of bounds", bcols) if (s_lo_ex > 0 or (s_hi_ex is not None and s_hi_ex < 0)) else ("OK", [], "", [])
    ng, lo, s_lo, s_hi, cols = cnt - 1, 0, s_lo_ex, _min_o(s_hi_ex, hi_cap if proven_hi else None), [c for c, _ in g_rules]
    cons, all_sd, bf_sd, lnz, bf_min, max_iv, rng_iv, sel_all = [], [], [], None, None, None, None, tuple(range(ng))
    for c, (_, _, pos, _, sm) in g_rules:
        k, cell, bs = (ng if pos == "but the first" else cnt), row.get(c), blanks.get(c)
        if gsolve._blank(bs, k):
            if cell is None: continue
            return "NONE", f"{c} should be blank", [c]
        if not (iv := gsolve.cell_iv(cell, sm, k)): return "NONE", f"{c} invalid", [c]
        c0, c1 = iv
        if pos == "all" and sm == "min":
            if not c0 <= 0 <= c1: return "NONE", f"{c} min must be 0", [c]
        elif sm in ("sum", "mean"): s_lo, s_hi = max(s_lo, c0), _min_o(s_hi, c1)
        elif sm == "least not 0": lnz = _iv_int(lnz, iv)
        elif sm in ("st. dev. (n-1)", "st. dev. (n)"): (all_sd if pos == "all" else bf_sd).append((k, c0, c1)); pos == "but the first" and cons.append((sel_all, sm, c0, c1, None, None, c))
        elif sm == "min": lo = max(lo, c0); bf_min = _iv_int(bf_min, iv); cons.append((sel_all, sm, c0, c1, None, None, c))
        elif sm == "max" or (pos == "all" and sm == "range"): max_iv = _iv_int(max_iv, iv); cons.append((sel_all, "max", c0, c1, None, None, c))
        elif sm == "range": rng_iv = _iv_int(rng_iv, iv); cons.append((sel_all, sm, c0, c1, None, None, c))
    if any(x and x[0] > x[1] for x in (lnz, bf_min, max_iv, rng_iv)) or (s_hi is not None and s_lo > s_hi): return "NONE", "contradicting gap rules", cols + bcols
    hi_p = proven_hi or max_iv is not None or s_hi is not None
    hi = min(hi_cap if proven_hi else (max_iv[1] if max_iv else (s_hi if s_hi is not None else max(hi_cap, (bf_min[1] if bf_min else 0) + 30))), max_iv[1] if max_iv else 10**12)
    if lo > hi or s_lo > ng * hi or (s_hi is not None and s_hi < ng * lo): return ("NONE", "gap bounds contradict", cols + bcols) if hi_p else ("LIMIT", None, "", [])
    s_hi_e = ng * hi if s_hi is None else s_hi
    if not all_sd and not lnz:
        sol, prov = gsolve._by_moments(momsolve.plug(cons + [(sel_all, "sum", s_lo, s_hi_e, None, None, "_s")], ng, 0, lo, hi), ng, lo, max_st)
        if sol is not None: return "OK", sol, "", []
        if prov: return ("NONE", "no whole-second gaps", cols + bcols) if hi_p else ("LIMIT", None, "", [])
    if not lnz: nzs = [ng]
    elif lnz[0] == lnz[1] == 0:
        if lo > 0: return "NONE", "gap min forbids 0", cols + bcols
        nzs = [0]
    elif lnz[0] > 0: nzs = [nz for nz in range(ng, 0, -1) if not bf_min or ((bf_min[0] <= lnz[1] and bf_min[1] >= max(lo, lnz[0])) if nz == ng else bf_min[0] <= 0 <= bf_min[1])]
    else: return "LIMIT", None, "", []
    need, saw_lim, sds = _empty_need(), False, all_sd + bf_sd
    for nz in nzs:
        if not nz:
            if s_lo <= 0 <= s_hi_e and all(gsolve.matches(gsolve._summary([0] * (ng if r[2] == "but the first" else cnt), r[4], blanks.get(c)), row.get(c)) for c, r in g_rules): return "OK", [0] * ng, "", []
            continue
        a = max(lo, lnz[0]) if lnz else lo
        m_iv = _iv_int((max(a, lnz[0]), lnz[1]), bf_min if nz == ng else None) if lnz else bf_min
        if m_iv and m_iv[0] > m_iv[1]: continue
        mx_i, rn_i = (_iv_int(max_iv, rng_iv), None) if (nz < ng and rng_iv) else (max_iv, rng_iv)
        if not sds and nz < ng:
            snz = tuple(range(nz)); cnz = [(snz, "sum", s_lo, s_hi_e, None, None, "_s")] + ([(snz, "min", *m_iv, None, None, "_m")] if m_iv else []) + ([(snz, "max", *mx_i, None, None, "_M")] if mx_i else []) + ([(snz, "range", *rn_i, None, None, "_r")] if rn_i else [])
            sol, prov = gsolve._by_moments(momsolve.plug(cnz, nz, 0, a, hi), nz, a, max_st)
            if sol is not None: return "OK", [0] * (ng - nz) + sol, "", []
            saw_lim |= not prov; continue
        ms, mv = _solve_m(nz, a, hi, s_lo, s_hi_e, sds, m_iv, mx_i, rn_i, need, max_st)
        if ms == "OK": return "OK", [0] * (ng - nz) + mv, "", []
        saw_lim |= ms == "LIMIT"
    return ("LIMIT", None, "", []) if (saw_lim or not hi_p) else ("NONE", "no whole-second gaps", cols + bcols)

def _four(r): return r if len(r) == 4 else (r[0], None, r[1], r[2])      # NONE comes as (status, reason, columns)

def _build_times(gc, gs, nc, ns, bnd, rng, prefer, first_try):
    st, en, rv, cl = bnd; cs0, cs1 = sum(gc) * US, sum(gc) * US + (nc - 1) * MX; ss0, ss1 = sum(gs) * US, sum(gs) * US + max(0, ns - 1) * MX; opts = []
    e0, e1, rl, rh = max(en[0], cl[0]), _min_o(en[1], cl[1]), max(rv[0], cs0, ss0 if ns else 0), _min_o(rv[1], cs1)
    if (e1 is None or e0 <= e1) and rl <= rh:
        s0, s1 = max(st[0], e0 - rh), _min_o(st[1], _sub_o(e1, rl))
        if s1 is None or s0 <= s1: opts.append((1, s0, s1, e0, e1, rl, rh))
    if ns and (rv[1] is None or max(rv[0], cs0, ss0) <= rv[1]):
        rl, rh = max(rv[0], cs0, ss0), rv[1]
        s0, s1 = max(st[0], cl[0] - cs1, 0 if rh is None else max(en[0], cl[0]) - rh), _min_o(_min_o(st[1], _sub_o(cl[1], cs0)), _sub_o(en[1], rl))
        if s1 is None or s0 <= s1: opts.append((2, s0, s1, en[0], en[1], rl, rh))
    if not opts: return None
    mode, s0, s1, e0, e1, rl, rh = rng.choice([o for o in opts if o[0] == prefer] or opts)
    t0 = s0 if (s1 is None or first_try) else rng.randint(s0, s1)
    el, eh = max(e0, t0 + rl, cl[0] if mode == 2 else 0), _min_o(e1, _add_o(t0, rh))
    te = el if (eh is None or first_try) else rng.randint(el, eh)
    tcl = te if mode == 1 else rng.randint(max(cl[0], t0 + cs0), _min_o(cl[1], min(te, t0 + cs1)) if cl[1] is not None else min(te, t0 + cs1))
    tc = [t0]; [tc.append(tc[-1] + d) for d in _spread(gc, tcl - t0 - cs0, rng, not first_try)]; out = [(t, "client") for t in tc]
    if ns:
        ts0, tsl = (rng.randint(max(t0, te - ss1), te - ss0), te) if mode == 2 else (ts0_ := rng.randint(t0, te - ss0), rng.randint(ts0_ + ss0, min(te, ts0_ + ss1)))
        ts = [ts0]; [ts.append(ts[-1] + d) for d in _spread(gs, tsl - ts0 - ss0, rng, not first_try)]; out.extend((t, "server") for t in ts)
    return sorted(out, key=lambda x: (x[0], -1 if (x[0] == t0 and x[1] == "client") else (2 if (x[0] == te and x[1] == ("client" if mode == 1 else "server")) else 0), rng.random()))

def breaks_limit(pkts, limits):
    """True when a packet arrives while a learned time limit of the recorder is passed: (state, clock, safe seconds)"""
    seen, fin, rst = {}, {}, None
    for i, p in enumerate(pkts):
        t, s = p["us"], p["side"]; o = "server" if s == "client" else "client"
        if i:
            f = sorted(fin.values()); clock = {"gap": t - pkts[i - 1]["us"], "row": t - pkts[0]["us"], "side": t - seen.get(s, t), "other": t - seen.get(o, t), "fin1": t - f[0] if f else None, "fin2": t - f[1] if len(f) > 1 else None, "rst": None if rst is None else t - rst}
            state = {"always": True, "anyFIN": bool(f), "bothFIN": len(f) > 1, "anyRST": rst is not None}
            if any(state[a] and clock[c] is not None and clock[c] > x * US for a, c, x in limits): return True
        seen[s] = t
        if p["flags"] & 1: fin.setdefault(s, t)
        if p["flags"] & 4 and rst is None: rst = t
    return False

def _even_times(nc, ns, bnd, t, rng):
    """no rule on gaps: packets at even distances from start to end, the two sides mixed in proportion, later tries at random"""
    st, en, rv, cl = bnd; t0 = st[0]; te = max(en[0], t0 + rv[0], cl[0])
    if (en[1] is not None and te > en[1]) or (rv[1] is not None and te - t0 > rv[1]): return None
    N = nc + ns; last = "client" if (cl[0] >= te or not ns or t % 2) and nc > 1 or not ns else "server"
    c, s = nc - 1 - (last == "client" and N > 1), ns - (last == "server")
    mid = [((i + .5) / c, "client") for i in range(c)] + [((i + .5) / s, "server") for i in range(s)]
    if t > 1: mid = [(x + rng.uniform(-.1, .1) * (t % 9), z) for x, z in mid]
    order = ["client"] + [z for _, z in sorted(mid)] + ([last] if N > 1 else [])
    return [(t0 + (te - t0) * i // max(1, N - 1), z) for i, z in enumerate(order)]

def place(packets_by_side, flags, rules, blanks, end_rule, row, tries=200, seed=0, limits=()):
    import gsolve
    pc, ps, old = packets_by_side.get("client", []), packets_by_side.get("server", []), ["client" if x in ("client", 0) else "server" for x in flags]
    if not any(is_time_rule(r) for r in rules.values()):
        ci = si = 0; out = []
        for s in old: p = dict(pc[ci] if s == "client" else ps[si]); p["us"] = (ci + si) * 1000; out.append(p); ci, si = ci + (s == "client"), si + (s == "server")
        return ("OK", out)
    nc, ns = len(pc), len(ps)
    if not nc: return ("NONE", "first packet must be client", [])
    br, rsn, cols = _time_bounds(rules, blanks, row, nc, ns)
    if br is None: return ("NONE", rsn, cols)
    st, en, rv, cl, bcols = br
    c_gr = [(c, r) for c, r in rules.items() if is_time_rule(r) and r[3] == "gap on its side, whole s" and r[0] == "client"]
    s_gr = [(c, r) for c, r in rules.items() if is_time_rule(r) and r[3] == "gap on its side, whole s" and r[0] == "server"]
    c_slo = max(0, gsolve._cdiv(cl[0] - st[1] - (nc - 1) * MX, US) if (cl[0] > 0 and st[1] is not None) else 0, gsolve._cdiv(rv[0] - (nc - 1) * MX, US) if (not ns and rv[0] > 0) else 0)
    c_shi, cp, sp = _min_o((cl[1] - st[0]) // US if cl[1] is not None else None, rv[1] // US if rv[1] is not None else None), (rv[1] is not None or cl[1] is not None), rv[1] is not None
    cst, gc, cr, cc = _four(_side_gaps(nc, c_gr, blanks, row, c_slo, c_shi, c_shi if cp else 60, cp, bcols, 20000))
    if cst != "OK": return ("NONE", cr, cc) if cst == "NONE" else ("LIMIT", None)
    sst, gs, sr, sc = _four(_side_gaps(ns, s_gr, blanks, row, 0, rv[1] // US if sp else None, rv[1] // US if sp else 60, sp, bcols, 20000))
    if sst != "OK": return ("NONE", sr, sc) if sst == "NONE" else ("LIMIT", None)
    pin = {"client": set(), "server": set()}
    for sd, _, pos, v, sm in rules.values():
        if v == "gap on its side, whole s": continue
        for t in (("client", "server") if sd == "both sides" else (sd,)):
            k = nc if t == "client" else ns
            if sm in gsolve.ORDER_SUMS: pin[t].update(range(k))
            elif pos in ("the first", "but the first") and (sd != "both sides" or t == "client"): pin[t].add(0)
            elif pos == "the second": pin[t].add(1 if sd != "both sides" or t == "client" else 0)
            elif pos in ("the last", "but the last"): pin[t].add(k - 1)
    assign = lambda lst, ps_: (it := iter(sorted([i for i in range(len(lst)) if i not in ps_], key=lambda i: (bool(lst[i]["flags"] & 4), bool(lst[i]["flags"] & 1))))) and [lst[i if i in ps_ else next(it)] for i in range(len(lst))]
    c_rst, s_rst = any(p["flags"] & 4 for p in pc), any(p["flags"] & 4 for p in ps)
    prefer, rng, ac, as_ = (1 if (end_rule[0] and c_rst and not s_rst) else (2 if (end_rule[0] and s_rst and not c_rst) else 0)), random.Random(seed), assign(pc, pin["client"]), assign(ps, pin["server"])
    spare = None
    for t in range(tries):
        gc_s, gs_s = gc[:], gs[:]; rng.shuffle(gc_s); rng.shuffle(gs_s)
        merged = _even_times(nc, ns, (st, en, rv, cl), t, rng) if not c_gr and not s_gr else _build_times(gc_s, gs_s, nc, ns, (st, en, rv, cl), rng, prefer, t == 0)
        if merged is None: continue
        ci = si = 0; out = []
        for us, s in merged: p = dict(ac[ci] if s == "client" else as_[si]); p["us"] = us; out.append(p); ci, si = ci + (s == "client"), si + (s == "server")
        e = gsolve.ends([(p["side"], p["flags"]) for p in out], end_rule)
        if (e is None or e == len(out) - 1) and all(gsolve.matches(gsolve.eval_rule(out, r, blanks.get(c)), row.get(c)) for c, r in rules.items() if r[3] != "gap on its side, s"):
            if not breaks_limit(out, limits): return ("OK", out)
            spare = spare or out
    if spare: spare[0]["near_limit"] = True; return ("OK", spare)
    return ("LIMIT", None)

def _bf_time(rules, blanks, row, grid):
    import gsolve
    return any(gsolve.matches(nc := sides.count("client"), row["cn"]) and gsolve.matches(N - nc, row["sm"]) and all(gsolve.matches(gsolve.eval_rule([{"side": sides[i], "flags": 0, "us": ts[i]} for i in range(N)], r, blanks.get(c)), row.get(c)) for c, r in rules.items()) for N in range(1, 5) for tail in itertools.product(("client", "server"), repeat=N - 1) for sides in (("client",) + tail,) for ts in itertools.combinations_with_replacement(grid, N))

def selftest(seed):
    import gsolve
    rng, ca, cb, grid = random.Random(seed), {}, {}, (0, 500000, 1000000, 1500000, 2000000, 2500000, 3000000)
    for _ in range(400):
        N, er = rng.randint(1, 60), (rng.choice([False, True]), rng.choice([False, True])); nc = rng.randint(1, N); ns, t0 = N - nc, rng.randint(0, 5000000)
        tc = [t0]; [tc.append(tc[-1] + rng.randint(0, 30) * US + rng.randint(0, MX)) for _ in range(nc - 1)]; raw = [(t, "client") for t in tc]
        if ns: ts = [rng.randint(t0, tc[-1] + 5 * US)]; [ts.append(ts[-1] + rng.randint(0, 30) * US + rng.randint(0, MX)) for _ in range(ns - 1)]; raw.extend((t, "server") for t in ts)
        raw.sort(key=lambda x: (x[0], 0 if x[1] == "client" else 1))
        while True:
            fls = [rng.randint(0, 255) & (~4 if (er[0] and i < N - 1) else 255) & (~1 if (er[1] and i < N - 1 and rng.random() < 0.7) else 255) for i in range(N)]
            if (e := gsolve.ends([(raw[i][1], fls[i]) for i in range(N)], er)) is None or e == N - 1: break
        pkts = [{"side": raw[i][1], "flags": fls[i], "TTL": rng.randint(1, 128), "us": raw[i][0]} for i in range(N)]
        rules = {"cn": ("client", "every packet", "all", "one", "sum"), "sm": ("server", "every packet", "all", "one", "sum"), "ts": ("both sides", "every packet", "all", "TTL", "sum"), "am": (rng.choice(("client", "both sides")), "every packet", "all", "arrival ms", "min"), "aM": (rng.choice(("client", "both sides")), "every packet", "all", "arrival ms", "max"), "rg": ("both sides", "every packet", "all", "arrival us", "range, thousands"), **{f"g{j}": (rng.choice(("client", "server")), "every packet", rng.choice(("all", "but the first")), "gap on its side, whole s", rng.choice(GAP_SUMS)) for j in range(6)}}
        blanks = {c: rng.choice([None, (0,), (1,), (0, 1)]) for c in rules if c not in ("cn", "sm")}; row = {c: gsolve.eval_rule(pkts, r, blanks.get(c)) for c, r in rules.items()}
        res = gsolve.solve(rules, blanks, er, row, max_packets=60, max_steps=10000); assert res["status"] != "IMPOSSIBLE", (seed, res, rules, row)
        if res["status"] == "BUILT": assert all(gsolve.matches(gsolve.eval_rule(res["packets"], r, blanks.get(c)), row[c]) for c, r in rules.items()) and ((e := gsolve.ends([(p["side"], p["flags"]) for p in res["packets"]], er)) is None or e == len(res["packets"]) - 1)
        ca[res["status"]] = ca.get(res["status"], 0) + 1
    for _ in range(400):
        N = rng.randint(1, 4); sides, ts = ["client"] + [rng.choice(("client", "server")) for _ in range(N - 1)], sorted(rng.choice(grid) for _ in range(N))
        pkts = [{"side": sides[i], "flags": 0, "us": ts[i]} for i in range(N)]; rules = {"cn": ("client", "every packet", "all", "one", "sum"), "sm": ("server", "every packet", "all", "one", "sum")}
        for j in range(5): k = rng.randrange(3); rules[f"t{j}"] = (rng.choice(("client", "both sides")), "every packet", "all", "arrival ms", rng.choice(("min", "max"))) if k == 0 else (("both sides", "every packet", "all", "arrival us", "range, thousands") if k == 1 else (rng.choice(("client", "server")), "every packet", rng.choice(("all", "but the first")), "gap on its side, whole s", rng.choice(GAP_SUMS)))
        blanks = {c: rng.choice([None, (0,), (1,), (0, 1)]) for c in rules if c not in ("cn", "sm")}; row = {c: gsolve.eval_rule(pkts, r, blanks.get(c)) for c, r in rules.items()}
        mc = f"t{rng.randrange(5)}"; row[mc] = rng.choice([None, 0, 1, 2, 500, 1000, 2000, (row[mc] or 0) + 1]); res = gsolve.solve(rules, blanks, (False, False), row, max_packets=4, max_steps=5000)
        if res["status"] == "IMPOSSIBLE": assert not _bf_time(rules, blanks, row, grid) and res["columns"] and gsolve.solve({c: rules[c] for c in res["columns"]}, blanks, (False, False), row, max_packets=4, max_steps=5000)["status"] == "IMPOSSIBLE"
        cb[res["status"]] = cb.get(res["status"], 0) + 1
    print("a:", ca, "limit_share:", ca.get("UNDECIDED", 0) / 400, "b:", cb)

if __name__ == "__main__" and len(sys.argv) >= 3 and sys.argv[1] == "test": selftest(int(sys.argv[2]))
