import itertools, math, random, sys
from fractions import Fraction
def _cdiv(a, b): return -(-a // b)
def _qmin(r, s): q, m = divmod(s, r); return (r - m) * q * q + m * (q + 1) ** 2
def _qmax(r, s, lo, hi): nh, m = (0, 0) if hi == lo else divmod(s - r * lo, hi - lo); return r * lo * lo if hi == lo else nh * hi * hi + (r - nh - bool(m)) * lo * lo + ((lo + m) ** 2 if m else 0)
def _smin(r, s): q, m = divmod(s, r); return [q] * (r - m) + [q + 1] * m
def _smax(r, s, lo, hi): nh, m = (0, 0) if hi == lo else divmod(s - r * lo, hi - lo); return [lo] * r if hi == lo else [lo] * (r - nh - bool(m)) + ([lo + m] if m else []) + [hi] * nh
def _ex(r, lo, hi, s, qa, qb, st):
    st[0] += 1
    if st[0] > st[1]: st[2] = True; return None
    if r <= 1: return ([] if s == 0 and qa <= 0 <= qb else None) if not r else ([s] if lo <= s <= hi and qa <= s * s <= qb else None)
    if s < r * lo or s > r * hi: return None
    qa += (qa - s) & 1; qb -= (qb - s) & 1; qlo, qhi = _qmin(r, s), _qmax(r, s, lo, hi)
    if qa > qb or qlo > qb or qhi < qa: return None
    if qa <= qlo <= qb or qa <= qhi <= qb: return _smin(r, s) if qa <= qlo <= qb else _smax(r, s, lo, hi)
    if r == 2:
        a, b = max(lo, s - hi), s // 2
        if a > b: return None
        while a < b: m = (a + b) // 2; a, b = (a, m) if m * m + (s - m) ** 2 <= qb else (m + 1, b)
        return [a, s - a] if qa <= a * a + (s - a) ** 2 <= qb else None
    ex, sl = s - r * lo, r * hi - s
    if ex < r: fx = r - ex; res = _ex(ex, lo, hi, s - fx * lo, qa - fx * lo * lo, qb - fx * lo * lo, st); return None if res is None else [lo] * fx + res
    if sl < r: fx = r - sl; res = _ex(sl, lo, hi, s - fx * hi, qa - fx * hi * hi, qb - fx * hi * hi, st); return None if res is None else res + [hi] * fx
    r1 = r - 1; a, b = max(lo, s - r1 * hi), s // r; xh = b
    if a > b: return None
    while a < b: m = (a + b) // 2; a, b = (a, m) if m * m + _qmin(r1, s - m) <= qb else (m + 1, b)
    x1, a, b = a, a, xh
    while a < b: m = (a + b + 1) // 2; a, b = (m, b) if m * m + _qmax(r1, s - m, m, hi) >= qa else (a, m - 1)
    if x1 > a or x1 * x1 + _qmin(r1, s - x1) > qb or a * a + _qmax(r1, s - a, a, hi) < qa: return None
    for x in range(a, x1 - 1, -1):
        res = _ex(r1, x, hi, s - x, qa - x * x, qb - x * x, st)
        if res is not None: return [x] + res
        if st[2]: return None
    return None
def _step(x, y, lo, hi, hr): w, tm = y - x, min(x - lo, hi - y); t = tm if 2 * tm * (w + tm) <= hr else (math.isqrt(w * w + 2 * hr) - w) // 2; return t, 2 * t * (w + t)
def _greedy(r, lo, hi, sr, a, b, st):
    xs, cur, p, j = _smin(r, sr), _qmin(r, sr), 0, r - 1
    while cur < a and p < j:
        st[0] += 1
        if st[0] > st[1]: return xs, cur, True
        if xs[p] == lo or xs[j] == hi: p += xs[p] == lo; j -= xs[j] == hi; continue
        if xs[p] > xs[j] or 2 * (xs[j] - xs[p] + 1) > b - cur: p += 1; j -= 1; continue
        t, d = _step(xs[p], xs[j], lo, hi, b - cur); xs[p] -= t; xs[j] += t; cur += d
    if cur < a: xs.sort()
    while cur < a:
        st[0] += 1
        if st[0] > st[1]: return xs, cur, True
        hr, best = b - cur, None
        for i in range(r - 1):
            u, v = (i, i + 1) if xs[i] <= xs[i + 1] else (i + 1, i)
            if xs[u] > lo and xs[v] < hi and 2 * (xs[v] - xs[u] + 1) <= hr: t, d = _step(xs[u], xs[v], lo, hi, hr); best = max(best, (d, u, v, t)) if best else (d, u, v, t)
        if not best: break
        d, u, v, t = best; xs[u] -= t; xs[v] += t; cur += d
    return xs, cur, False
def _finish(xs, cur, lo, hi, a, b, st):
    r, mid = len(xs), (lo + hi) // 2; bm = sorted(range(r), key=lambda i: abs(xs[i] - mid)); sr = sorted(range(r), key=lambda i: xs[i])
    for raw in (bm[:6], sr[:2] + bm[:2] + sr[-2:]):
        ix = list(dict.fromkeys(raw)); ss = sum(xs[i] for i in ix); qs = sum(xs[i] * xs[i] for i in ix)
        sub = [0, min(4000, st[1] - st[0]), False]; res = _ex(len(ix), lo, hi, ss, qs + a - cur, qs + b - cur, sub); st[0] += sub[0]
        if res is not None: d = dict(zip(ix, res)); return [d.get(i, x) for i, x in enumerate(xs)]
        if st[0] > st[1]: st[2] = True; return None
    return None
def _in(iv, x): return iv is None or iv[0] <= x <= iv[1]
def _iva(a, b): return b if a is None else (a if b is None else (max(a[0], b[0]), min(a[1], b[1])))
def moments(k, lo, hi, need, s_iv, q_iv, v_iv, max_steps):
    nd = list(dict.fromkeys(need))
    if k < 0 or lo > hi or any(v < lo or v > hi for v in nd) or len(nd) > k or any(iv is not None and iv[0] > iv[1] for iv in (s_iv, q_iv, v_iv)): return "NONE", "bounds/need"
    if k == 0: return ("OK", []) if all(_in(iv, 0) for iv in (s_iv, q_iv, v_iv)) else ("NONE", "k=0")
    r, sn, qn = k - len(nd), sum(nd), sum(x * x for x in nd)
    if r == 0: return ("OK", nd) if _in(s_iv, sn) and _in(q_iv, qn) and _in(v_iv, k * qn - sn * sn) else ("NONE", "fixed mismatch")
    S0, S1 = (max(sn + r * lo, s_iv[0]), min(sn + r * hi, s_iv[1])) if s_iv is not None else (sn + r * lo, sn + r * hi)
    if q_iv is not None and q_iv[1] < 0: return "NONE", "negative q"
    if q_iv is not None: sm = math.isqrt(k * q_iv[1]); S0, S1 = max(S0, -sm, (math.isqrt(q_iv[0] - 1) + 1) if lo >= 0 and q_iv[0] > 0 else S0), min(S1, sm)
    if S0 > S1: return "NONE", "sum range"
    st = [0, max_steps, False]
    for S in range(S0, S1 + 1):
        st[0] += 1
        if st[0] > st[1]: return "LIMIT", None
        sr = S - sn; a, b = _qmin(r, sr), _qmax(r, sr, lo, hi)
        a, b = (max(a, q_iv[0] - qn), min(b, q_iv[1] - qn)) if q_iv is not None else (a, b); a, b = (max(a, _cdiv(S * S + v_iv[0], k) - qn), min(b, (S * S + v_iv[1]) // k - qn)) if v_iv is not None else (a, b)
        a += (a - sr) & 1; b -= (b - sr) & 1
        if a > b: continue
        if r <= 6: res = _ex(r, lo, hi, sr, a, b, st)
        else:
            xs, cur, hit = _greedy(r, lo, hi, sr, a, b, st)
            if hit: return "LIMIT", None
            res = xs if a <= cur <= b else (_finish(xs, cur, lo, hi, a, b, st) or (None if st[2] else _ex(r, lo, hi, sr, a, b, st)))
        if res is not None: return "OK", nd + res
        if st[2]: return "LIMIT", None
    return "NONE", "no solution"
def _grp(sel, rs, lo, hi, nd0=()):
    lg, hg, nd, si, vi = lo, hi, list(nd0), None, None
    for sm, c0, c1 in rs: lg, hg, nd, si, vi = (max(lg, c0), hg, nd + [c0], si, vi) if sm == "min" else ((lg, min(hg, c1), nd + [c1], si, vi) if sm == "max" else ((lg, hg, nd, _iva(si, (c0, c1)), vi) if sm in ("sum", "mean") else (lg, hg, nd, si, _iva(vi, (c0, c1)))))
    nd = list(dict.fromkeys(nd))
    return None if lg > hg or any(v < lg or v > hg for v in nd) or len(nd) > len(sel) or any(iv is not None and iv[0] > iv[1] for iv in (si, vi)) else (sel, (len(sel), lg, hg, nd, si, None, vi))
def plug(cons, n, m, lo, hi):
    ok_sm, by = ("sum", "mean", "min", "max", "st. dev. (n-1)", "st. dev. (n)"), {}
    for sel, sm, c0, c1, bm, un, _ in cons:
        if bm is not None or un is not None or sm not in ok_sm or (sm in ("min", "max") and c0 != c1): return None
        by.setdefault(frozenset(sel), []).append((sm, c0, c1))
    C, S, U, sets = frozenset(range(n)), frozenset(range(n, n + m)), frozenset(range(n + m)), list(by)
    if len(sets) >= 2 and U in by and n and m and all(sm in ("min", "max") for sm, _, _ in by[U]) and set(sets) - {U} <= {C, S}:
        ulo, uhi = max([lo] + [c0 for sm, c0, _ in by[U] if sm == "min"]), min([hi] + [c1 for sm, _, c1 in by[U] if sm == "max"]); und = list(dict.fromkeys(c0 for _, c0, _ in by[U]))
        if ulo > uhi or any(v < ulo or v > uhi for v in und): return []
        return [[gc, gs] for mk in itertools.product((0, 1), repeat=len(und)) if (gc := _grp(tuple(range(n)), by.get(C, ()), ulo, uhi, [v for v, b in zip(und, mk) if not b])) and (gs := _grp(tuple(range(n, n + m)), by.get(S, ()), ulo, uhi, [v for v, b in zip(und, mk) if b]))]
    if any(a & b for i, a in enumerate(sets) for b in sets[i + 1:]): return None
    if (rem := U - frozenset().union(*sets)): by[rem] = []
    out = [_grp(tuple(sorted(fs)), rs, lo, hi) for fs, rs in by.items()]
    return [] if None in out else [out]
def _civ(cell, sm, k):
    c = Fraction(float(cell)); t = min(Fraction(1e-6) * max(Fraction(1), abs(c)), Fraction(0.005)); lo, hi = c - t, c + t
    a, b = (math.ceil(k * lo), math.floor(k * hi)) if sm == "mean" else ((math.ceil(k * (k - 1) * max(Fraction(0), lo) ** 2), math.floor(k * (k - 1) * hi * hi)) if sm == "st. dev. (n-1)" else (math.ceil(lo), math.floor(hi)))
    return (a, b) if a <= b else None
def selftest(seed):
    rng, la, oa, ob, nb = random.Random(seed), 0, 0, 0, 0
    for _ in range(2000):
        k = rng.randint(2, 200); xs = [rng.randint(40, 1500) for _ in range(k)]; s, mn, mx = sum(xs), min(xs), max(xs); mu = s / k; sd = math.sqrt(sum((x - mu) ** 2 for x in xs) / (k - 1))
        s_iv, v_iv = _iva(_civ(s, "sum", k), _civ(mu, "mean", k)), _civ(sd, "st. dev. (n-1)", k); lo, hi, nd = (mn, mx, [mn, mx]) if rng.random() < 0.7 else (40, 1500, [])
        st, mv = moments(k, lo, hi, nd, s_iv, None, v_iv, 200000); assert st != "NONE", (seed, k, lo, hi, nd, s_iv, v_iv)
        if st == "OK": oa += 1; ss = sum(mv); sq = sum(x * x for x in mv); assert len(mv) == k and all(lo <= x <= hi for x in mv) and all(v in mv for v in nd) and _in(s_iv, ss) and _in(v_iv, k * sq - ss * ss)
        else: la += 1
    for _ in range(2000):
        k = rng.randint(0, 5); lo = rng.randint(0, 2); hi = rng.randint(lo, 6); xs = [rng.randint(lo, hi) for _ in range(k)]; nd = list(dict.fromkeys(rng.sample(xs, rng.randint(0, min(k, 3))) + ([rng.randint(lo, hi)] if rng.random() < 0.2 else [])))
        s, q = sum(xs), sum(x * x for x in xs); pi = lambda x: None if rng.random() < 0.25 else (x + rng.randint(-3, 2), x + rng.randint(-2, 3)); s_iv, q_iv, v_iv = pi(s), pi(q), pi(k * q - s * s)
        chk = lambda ys: all(w in ys for w in nd) and _in(s_iv, sum(ys)) and _in(q_iv, sum(x * x for x in ys)) and _in(v_iv, k * sum(x * x for x in ys) - sum(ys) ** 2)
        bf = any(chk(ys) for ys in itertools.combinations_with_replacement(range(lo, hi + 1), k)); st, mv = moments(k, lo, hi, nd, s_iv, q_iv, v_iv, 200000)
        assert st in ("OK", "NONE") and (st == "OK") == bf and (st != "OK" or (len(mv) == k and all(lo <= x <= hi for x in mv) and chk(mv))), (seed, k, lo, hi, nd, s_iv, q_iv, v_iv, st, bf)
        ob += st == "OK"; nb += st == "NONE"
    print(f"a: OK={oa} LIMIT={la} ({la / 2000:.3%}) b: OK={ob} NONE={nb}")
if __name__ == "__main__" and len(sys.argv) >= 3 and sys.argv[1] == "test": selftest(int(sys.argv[2]))
