import math, random, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import momsolve, timesolve
from fractions import Fraction
FLAG_BITS = {"FIN bit": 1, "SYN bit": 2, "RST bit": 4, "PSH bit": 8, "ACK bit": 16, "CWR bit": 128}
DEFAULT_RANGES = {"TTL": (0, 255), "window": (0, 65535), "TOS byte": (0, 255), "IP length": (40, 1500), "flags": (0, 255), "one": (1, 1)}
SIDES, POSITIONS = ("client", "server", "both sides"), ("all", "but the first", "but the last", "the first", "the second", "the last")
BLANK_SUMS, ORDER_SUMS = ("sum", "min", "max", "mean", "st. dev. (n-1)", "st. dev. (n)"), ("least, 0 = not set", "first that is not 0")
SUMMARIES = BLANK_SUMS = BLANK_SUMS + ("OR", "range", "least not 0") + ORDER_SUMS      # any summary may have a blank cell
def _blank(s, k): return s is not None and (k == s if isinstance(s, int) else k in s)
def matches(y, c): return (y is None and c is None) if (y is None or c is None) else abs(y - c) <= min(1e-6 * max(1.0, abs(c)), 0.005)
def sel_idx(sides, sd, pos):
    ix = list(range(len(sides))) if sd == "both sides" else [i for i, s in enumerate(sides) if s == sd]
    return {"all": ix, "but the first": ix[1:], "but the last": ix[:-1], "the first": ix[:1], "the second": ix[1:2], "the last": ix[-1:]}[pos]
def fval(p, v): return 1 if v == "one" else (int(bool(p["flags"] & FLAG_BITS[v])) if v in FLAG_BITS else (p["us"] // 1000 if v == "arrival ms" and "us" in p else (p["us"] if v == "arrival us" else p[v])))
def _summary(xs, sm, bs=None):
    k = len(xs)
    if sm in BLANK_SUMS + ("range, thousands",) and _blank(bs, k): return None
    if not k: return 0
    if sm == "OR": a = 0; [a := a | x for x in xs]; return a
    if sm == "least, 0 = not set": s = 0; [s := x if (not s or x < s) else s for x in xs]; return s
    if sm == "least not 0": nz = [x for x in xs if x]; return min(nz) if nz else 0
    if sm == "range, thousands": return (max(xs) - min(xs)) // 1000
    if sm in ("st. dev. (n-1)", "st. dev. (n)"):
        return 0.0 if k <= 1 else math.sqrt(sum((x - (mu := sum(xs) / k)) ** 2 for x in xs) / (k - (sm == "st. dev. (n-1)")))
    return {"sum": sum, "min": min, "max": max, "mean": lambda a: sum(a) / k, "range": lambda a: max(a) - min(a), "first that is not 0": lambda a: next((x for x in a if x), 0)}[sm](xs)
def eval_rule(pkts, rule, bs=None):
    if rule[3] == "gap on its side, whole s":
        prev, gs = {}, []
        for p in pkts: s = p["side"]; gs.append(0 if s not in prev else (p["us"] - prev[s]) // 1000000); prev[s] = p["us"]
        return _summary([gs[i] for i in sel_idx([p["side"] for p in pkts], rule[0], rule[2])], rule[4], bs)
    return _summary([fval(pkts[i], rule[3]) for i in sel_idx([p["side"] for p in pkts], rule[0], rule[2])], rule[4], bs)
def ends(flags_by_pkt, end_rule):
    rst_on, fin_on = end_rule; fc = fs = ac = as_ = 0
    for i, (sd, f) in enumerate(flags_by_pkt):
        if rst_on and (f & 4): return i
        if fin_on:
            fc, fs, ac, as_ = (fc | bool(f & 1), fs, ac, as_ | (fs & bool(f & 16))) if sd == "client" else (fc, fs | bool(f & 1), ac | (fc & bool(f & 16)), as_)
            if fc and fs and ac and as_: return i
    return None
def _cdiv(a, b): return -(-a // b)
def _qmin(r, s): q, m = divmod(s, r); return (r - m) * q * q + m * (q + 1) ** 2
def _qmax(r, s, lo, hi):
    if hi == lo: return r * lo * lo
    nh, m = divmod(s - r * lo, hi - lo); return nh * hi * hi + (r - nh - bool(m)) * lo * lo + ((lo + m) ** 2 if m else 0)
def _por(lo, hi): return lo | ((1 << (lo ^ hi).bit_length()) - 1)
def _msub(v, m): b = (v & ~m).bit_length(); return v if not b else (v & ~((1 << b) - 1)) | (m & ((1 << (b - 1)) - 1))
def _minsub(v, m):
    if not (v & ~m): return v
    b = 1 << ((v & ~m).bit_length() - 1); c = m & ~v & ~(b - 1); return m + 1 if not c else (v & ~((c & -c) - 1)) | (c & -c)
def cell_iv(cell, sm, k):
    if cell is None: return None
    c = Fraction(float(cell)); t = min(Fraction(1e-6) * max(Fraction(1), abs(c)), Fraction(0.005)); lo, hi = c - t, c + t
    if not k or (sm in ("st. dev. (n-1)", "st. dev. (n)", "range", "range, thousands") and k == 1): return (0, 0) if lo <= 0 <= hi else None
    if sm == "mean": a, b = math.ceil(k * lo), math.floor(k * hi)
    elif sm in ("st. dev. (n-1)", "st. dev. (n)"):
        if hi < 0: return None
        d, v0 = k - (sm == "st. dev. (n-1)"), max(Fraction(0), lo); a, b = math.ceil(k * d * v0 * v0), math.floor(k * d * hi * hi)
    else: a, b = math.ceil(lo), math.floor(hi)
    return (a, b) if a <= b else None
def _sd_ok(r, sc, qc, sl, sh, lu, hu, k, d0, d1):
    w, s0, q0 = hu - lu, sc + r * lu, qc + r * lu * lu
    if not w: return d0 <= k * q0 - s0 * s0 <= d1
    a0, f = max(0, min(r, (k * (hu + lu) - 2 * s0) // (2 * w))), lambda a: k * (q0 + a * (hu * hu - lu * lu)) - (s0 + a * w) ** 2
    if max(f(a0), f(min(r, a0 + 1))) < d0: return False
    kc = k - r
    if kc and (k * q0 - s0 * s0 if sc <= kc * lu else (k * (qc + r * hu * hu) - (sc + r * hu) ** 2 if sc >= kc * hu else _cdiv(k * (kc * qc - sc * sc), kc))) > d1: return False
    st0, st1 = sc + sl, sc + sh; sm, sM = (0 if st0 <= 0 <= st1 else min(abs(st0), abs(st1))), max(abs(st0), abs(st1))
    if max(_cdiv(sm * sm + d0, k) - qc, _qmin(r, 0 if sl <= 0 <= sh else (sl if sl > 0 else sh))) > min((sM * sM + d1) // k - qc, max(_qmax(r, sl, lu, hu), _qmax(r, sh, lu, hu))): return False
    return sh - sl > 32 or any((a := max(_cdiv((sc + sr) ** 2 + d0, k) - qc, _qmin(r, sr))) + ((a - sr) & 1) <= min(((sc + sr) ** 2 + d1) // k - qc, _qmax(r, sr, lu, hu)) for sr in range(sl, sh + 1))
def _side_pairs(n, m): return ([(0, 0)] if (n + m <= 1 or not m) else [(1, 1)]) if n + m <= 2 else [(s, l) for s in (0, 1) for l in (0, 1) if n - 1 - (s == 0) - (l == 0) >= 0 and m - (s == 1) - (l == 1) >= 0]
def _sidx(n, m, sd, pos, sec, lst):
    if sd != "both sides": return tuple(sel_idx(["c"] * n + ["s"] * m, "c" if sd == "client" else "s", pos))
    last, N = (n - 1 if not lst else n + m - 1), n + m
    return {"all": tuple(range(N)), "but the first": tuple(range(1, N)), "but the last": tuple(i for i in range(N) if i != last), "the first": (0,) if n else (), "the last": (last,) if N else (), "the second": ((1,) if not sec else (n,)) if N >= 2 else ()}[pos]
def _one_sk(p, k): return k if p == "all" else max(0, k - 1) if p in ("but the first", "but the last") else int(k >= (2 if p == "the second" else 1))
def _one_iv(pos, cell, bs):
    sec, bt = int(pos == "the second"), pos in ("but the first", "but the last")
    if cell is None:
        ks = [v for v in (0, 1) if _blank(bs, v)]
        return None if not ks else ((ks[0], ks[-1]) if pos == "all" else (0 if not ks[0] else ks[0] + 1, ks[-1] + 1) if bt else (0 if not ks[0] else 1 + sec, sec if not ks[-1] else None))
    iv = cell_iv(cell, "sum", 1)
    if not iv or iv[0] != iv[1] or iv[0] < 0 or _blank(bs, iv[0]): return None
    v = iv[0]; return (v, v) if pos == "all" else ((0, 1) if not v else (v + 1, v + 1)) if bt else ((0, sec) if not v else ((1 + sec, None) if v == 1 else None))
def infer_counts(one_r, blanks, row, max_p):
    lo, hi = [0, 0, 0], [None, None, None]
    for c, (sd, _, pos, _, _) in one_r:
        if not (iv := _one_iv(pos, row.get(c), blanks.get(c))): return "IMPOSSIBLE", [], f"{c} invalid"
        j = SIDES.index(sd); lo[j] = max(lo[j], iv[0]); hi[j] = hi[j] if iv[1] is None else (iv[1] if hi[j] is None else min(hi[j], iv[1]))
    for _ in range(4):
        for a, b in ((0, 1), (1, 0)):
            if hi[b] is not None: lo[a] = max(lo[a], lo[2] - hi[b])
            if hi[2] is not None: hi[a] = hi[2] - lo[b] if hi[a] is None else min(hi[a], hi[2] - lo[b])
        if (hi[0] == 0 and lo[1] > 0) or any(hi[j] is not None and lo[j] > hi[j] for j in range(3)): return "IMPOSSIBLE", [], "contradicting counts"
        lo[0] = max(lo[0], int(lo[1] > 0)); lo[2] = max(lo[2], lo[0] + lo[1])
        if hi[0] is not None and hi[1] is not None: hi[2] = hi[0] + hi[1] if hi[2] is None else min(hi[2], hi[0] + hi[1])
    if hi[0] is None or hi[1] is None: return "UNDECIDED", [], "missing count rules"
    if lo[0] + lo[1] > max_p: return "UNDECIDED", [], "exceeds max_packets"
    big = hi[0] > max_p or hi[1] > max_p or (hi[2] is not None and hi[2] > max_p)
    ok = lambda n, m: all(matches(None if _blank(blanks.get(c), _one_sk(p, (n, m, n + m)[SIDES.index(sd)])) else _one_sk(p, (n, m, n + m)[SIDES.index(sd)]), row.get(c)) for c, (sd, _, p, _, _) in one_r)
    sm = [(n, m) for n in range(lo[0], min(hi[0], max_p) + 1) for m in range(lo[1], min(hi[1], max_p - n) + 1) if (n or not m) and ok(n, m)]
    return ("OK", sm, "") if sm else (("UNDECIDED", [], "exceeds max_packets") if big else ("IMPOSSIBLE", [], "contradicting counts"))
def _unord_ok(vals, n, m, sel, sm, t, sec, lst):
    ss, N, dead = set(sel), n + m, set()
    def dfs(ic, is_, st):
        i = ic + is_
        if i == N or (ic, is_, st) in dead: return i == N and st == (0 if not t else 1)
        for sd in ((0,) if not i else (sec,) if i == 1 else (lst,) if i == N - 1 else (0, 1)):
            if (not sd and ic >= n) or (sd and is_ >= m): continue
            ix, ns = (ic if not sd else n + is_), st
            if ix in ss: x = vals[ix]; ns = ((1 if x == t else 2) if (not st and x) else st) if sm[0] == "f" else (0 if not x else (1 if x == t else (2 if x > t else 3)) if st in (0, 2) else (3 if (st == 1 and x < t) else st))
            if dfs(ic + (not sd), is_ + sd, ns): return True
        dead.add((ic, is_, st)); return False
    return dfs(0, 0, 0)
def _build_cons(rlist, blanks, row, n, m, sec, lst, bmap=None):
    cons, last = [], (n - 1 if not lst else n + m - 1)
    for c, (sd, _, pos, _, sm) in rlist:
        sel = _sidx(n, m, sd, pos, sec, lst); k, cell = len(sel), row.get(c)
        if sm in BLANK_SUMS and _blank(blanks.get(c), k):
            if cell is None: continue
            return None
        if not (iv := cell_iv(cell, sm, k)): return None
        if not k or (sm in ("st. dev. (n-1)", "st. dev. (n)", "range") and k == 1): continue
        un = (last if pos in ("all", "but the first") else -1) if (sd == "both sides" and sm in ORDER_SUMS and k >= 2 and any(i < n for i in sel) and any(i >= n for i in sel)) else None
        cons.append((sel, sm, iv[0], iv[1], bmap.get(c) if bmap else None, un, c))
    return cons
def _prop(lo, hi, cons, sym):
    ch = True
    def sb(i, a, b):
        nonlocal ch
        if a > b: return False
        if a != lo[i] or b != hi[i]: lo[i], hi[i], ch = a, b, True
        return True
    while ch:
        ch = False
        for i, p in enumerate(sym):
            if p >= 0 and (not sb(i, max(lo[i], lo[p]), hi[i]) or not sb(p, lo[p], min(hi[p], hi[i]))): return False
        for sel, sm, c0, c1, bm, un, _ in cons:
            if bm is not None: continue
            k = len(sel)
            if sm in ("sum", "mean"):
                s0, s1 = sum(lo[i] for i in sel), sum(hi[i] for i in sel)
                if s0 > c1 or s1 < c0 or any(not sb(i, max(lo[i], c0 - s1 + hi[i]), min(hi[i], c1 - s0 + lo[i])) for i in sel): return False
            elif sm in ("min", "max"):
                im = sm == "min"
                if any(not sb(i, max(lo[i], c0) if im else lo[i], hi[i] if im else min(hi[i], c1)) for i in sel): return False
                cs = [i for i in sel if (lo[i] <= c1 if im else hi[i] >= c0)]
                if not cs or (len(cs) == 1 and not sb(cs[0], lo[cs[0]] if im else max(lo[cs[0]], c0), min(hi[cs[0]], c1) if im else hi[cs[0]])): return False
            elif sm == "range" and k >= 2:
                m0, m1, M0, M1 = min(lo[i] for i in sel), min(hi[i] for i in sel), max(lo[i] for i in sel), max(hi[i] for i in sel)
                if M1 - m0 < c0 or M0 - m1 > c1 or any(not sb(i, max(lo[i], M0 - c1), min(hi[i], m1 + c1)) for i in sel): return False
            elif sm == "OR":
                if c0 != c1: return False
                ps = 0
                for i in sel:
                    if lo[i] < 0 or c0 < 0: ps = c0; continue
                    if not sb(i, _minsub(lo[i], c0), _msub(min(hi[i], c0), c0)): return False
                    ps |= _por(lo[i], hi[i])
                if (ps & c0) != c0: return False
            elif sm in ORDER_SUMS:
                if c0 != c1 or (c0 and not any(lo[i] <= c0 <= hi[i] for i in sel)): return False
                if not c0 and sm[0] == "f" and any(not sb(i, max(lo[i], 0), min(hi[i], 0)) for i in sel): return False
                if sm[0] == "l" and (j := un if un is not None else sel[-1]) >= 0 and ((not c0 and not sb(j, max(lo[j], 0), min(hi[j], 0))) or (c0 > 0 and lo[j] >= 0 and not sb(j, max(lo[j], c0), hi[j]))): return False
            elif sm == "least not 0":
                if c0 == 0 and c1 == 0:
                    if any(not sb(i, max(lo[i], 0), min(hi[i], 0)) for i in sel): return False
                elif c0 > 0:
                    for i in sel:
                        if hi[i] < 0 or (lo[i] > 0 and not sb(i, max(lo[i], c0), hi[i])) or (lo[i] == 0 and hi[i] < c0 and not sb(i, 0, 0)): return False
                    cs = [i for i in sel if lo[i] <= c1 and hi[i] >= c0]
                    if not cs or (len(cs) == 1 and not sb(cs[0], max(lo[cs[0]], c0), min(hi[cs[0]], c1))): return False
                elif c1 < 0:
                    if any(not sb(i, max(lo[i], c0), hi[i]) for i in sel): return False
                    cs = [i for i in sel if lo[i] <= c1 and hi[i] >= c0]
                    if not cs or (len(cs) == 1 and not sb(cs[0], max(lo[cs[0]], c0), min(hi[cs[0]], c1))): return False
            elif k >= 2:
                fr = [i for i in sel if lo[i] < hi[i]]; sc, qc = sum(lo[i] for i in sel if lo[i] == hi[i]), sum(lo[i] ** 2 for i in sel if lo[i] == hi[i])
                if not fr and not (c0 <= k * qc - sc * sc <= c1): return False
                if fr and not c1 and any(not sb(i, a, b) for a, b in [(max(lo[i] for i in sel), min(hi[i] for i in sel))] for i in sel): return False
                if fr and not _sd_ok(len(fr), sc, qc, sum(lo[i] for i in fr), sum(hi[i] for i in fr), min(lo[i] for i in fr), max(hi[i] for i in fr), k, c0, c1): return False
    return True
def _sym_prev(N, cons, off=False):
    if off: return [-1] * N
    sigs, os_, seen, prev = [[] for _ in range(N)], set(), {}, [-1] * N
    for ci, (sel, sm, *_) in enumerate(cons):
        for i in sel: sigs[i].append(ci); os_.update([i] if sm in ORDER_SUMS else [])
    for i in range(N):
        if i not in os_: k = tuple(sigs[i]); prev[i] = seen.get(k, -1); seen[k] = i
    return prev
def _lok(cons, n, m, sec, lst, row, blanks):
    def ok(vals):
        for sel, sm, c0, c1, bm, un, col in cons:
            vv = [int(bool(v & bm)) for v in vals] if bm is not None else vals
            if un is not None and not _unord_ok(vv, n, m, sel, sm, c0, sec, lst): return False
            if un is None and (bm is not None or sm in ORDER_SUMS or sm == "least not 0") and not matches(_summary([vv[i] for i in sel], sm, blanks.get(col)), row.get(col)): return False
        return True
    return ok
def _iter_field(lo, hi, cons, sym, st, max_st, lok):
    st[0] += 1
    if st[0] > max_st: st[1] = True; return
    lo, hi = lo[:], hi[:]
    if not _prop(lo, hi, cons, sym): return
    best = min((i for i in range(len(lo)) if lo[i] < hi[i]), key=lambda i: hi[i] - lo[i], default=-1)
    if best == -1:
        if lok(lo): yield lo
        return
    m = None
    for c in cons:
        if c[1] == "OR" and c[4] is None and c[2] == c[3] >= 0 and best in c[0]: m = c[2] if m is None else (m & c[2])
    hv, v = (min(hi[best], m), _minsub(lo[best], m)) if (m is not None and lo[best] >= 0) else (hi[best], lo[best])
    while v <= hv:
        nlo, nhi = lo[:], hi[:]; nlo[best] = nhi[best] = v
        yield from _iter_field(nlo, nhi, cons, sym, st, max_st, lok)
        if st[1]: return
        v = _minsub(v + 1, m) if (m is not None and v >= 0) else v + 1
def find_order(fc_, ac_, fs_, sack, sec, lst, fin_on):
    n, m, N, dead = len(fc_), len(fs_), len(fc_) + len(fs_), set()
    if not fin_on: return [0] * N if N <= 1 else ([0, sec] if N == 2 else [0, sec] + [0] * (n - 1 - (sec == 0) - (lst == 0)) + [1] * (m - (sec == 1) - (lst == 1)) + [lst])
    def dfs(ic, is_, fc, fs, ac, as_):
        i = ic + is_
        if i == N or (ic, is_, fc, fs, ac, as_) in dead: return [] if i == N else None
        for sd in ((0,) if not i else (sec,) if i == 1 else (lst,) if i == N - 1 else (0, 1)):
            if (not sd and ic >= n) or (sd and is_ >= m): continue
            nfc, nfs, nac, nas = (fc | fc_[ic], fs, ac, as_ | (fs & ac_[ic])) if not sd else (fc, fs | fs_[is_], ac | (fc & sack[is_]), as_)
            if i < N - 1 and (nfc & nfs & nac & nas): continue
            if (r := dfs(ic + (not sd), is_ + sd, nfc, nfs, nac, nas)) is not None: return [sd] + r
        dead.add((ic, is_, fc, fs, ac, as_)); return None
    return dfs(0, 0, 0, 0, 0, 0)
def _solve_flags(fl_r, b_r, blanks, row, n, m, sec, lst, end_r, rng, st, max_st):
    N, rst_on, fin_on, last, (flo, fhi) = n + m, end_r[0], end_r[1], (n - 1 if not lst else n + m - 1), rng.get("flags", (0, 255))
    if all(r[4] == "OR" for _, r in fl_r) and (flo, fhi) == (0, 255):
        bc = {b: [] for b in (1, 2, 4, 8, 16, 32, 64, 128)}
        for c, r in b_r:
            if (cs := _build_cons([(c, r)], blanks, row, n, m, sec, lst)) is None: return "IMPOSSIBLE", None, None
            bc[FLAG_BITS[r[3]]].extend(cs)
        for c, (sd, _, pos, _, _) in fl_r:
            sel = _sidx(n, m, sd, pos, sec, lst)
            if _blank(blanks.get(c), len(sel)):
                if row.get(c) is None: continue
                return "IMPOSSIBLE", None, None
            iv = cell_iv(row.get(c), "OR", len(sel))
            if not iv or iv[0] != iv[1] or not (0 <= iv[0] <= 255): return "IMPOSSIBLE", None, None
            if sel: [bc[b].append((sel, "OR", int(bool(iv[0] & b)), int(bool(iv[0] & b)), None, None, c)) for b in bc]
        bits, fl, al = {}, [0] * N, [1] * N
        for b in (2, 4, 8, 32, 64, 128):
            hi = [0 if (b == 4 and rst_on and i != last) else 1 for i in range(N)]
            if (sol := next(_iter_field(fl, hi, bc[b], _sym_prev(N, bc[b], b == 4 and rst_on), st, max_st, _lok(bc[b], n, m, sec, lst, row, blanks)), None)) is None:
                return ("UNDECIDED" if st[1] else "IMPOSSIBLE"), None, None
            bits[b] = sol
        sf, sa = _sym_prev(N, bc[1], fin_on), _sym_prev(N, bc[16], fin_on)
        lf, la = _lok(bc[1], n, m, sec, lst, row, blanks), _lok(bc[16], n, m, sec, lst, row, blanks)
        if not fin_on:
            bits[1], bits[16] = next(_iter_field(fl, al, bc[1], sf, st, max_st, lf), None), next(_iter_field(fl, al, bc[16], sa, st, max_st, la), None)
            if bits[1] is None or bits[16] is None: return ("UNDECIDED" if st[1] else "IMPOSSIBLE"), None, None
            return "OK", [sum(b * bits[b][i] for b in bits) for i in range(N)], find_order(bits[1][:n], bits[16][:n], bits[1][n:], bits[16][n:], sec, lst, False)
        if next(_iter_field(fl, al, bc[16], sa, st, max_st, la), None) is None: return ("UNDECIDED" if st[1] else "IMPOSSIBLE"), None, None
        for fsol in _iter_field(fl, al, bc[1], sf, st, max_st, lf):
            for asol in _iter_field(fl, al, bc[16], sa, st, max_st, la):
                if (ord_ := find_order(fsol[:n], asol[:n], fsol[n:], asol[n:], sec, lst, True)) is not None:
                    bits[1], bits[16] = fsol, asol; return "OK", [sum(b * bits[b][i] for b in bits) for i in range(N)], ord_
                if st[1]: return "UNDECIDED", None, None
        return ("UNDECIDED" if st[1] else "IMPOSSIBLE"), None, None
    bmap = {c: FLAG_BITS[r[3]] for c, r in b_r}
    if (cons := _build_cons(fl_r + b_r, blanks, row, n, m, sec, lst, bmap)) is None: return "IMPOSSIBLE", None, None
    blok = _lok(cons, n, m, sec, lst, row, blanks)
    for vals in _iter_field([flo] * N, [fhi] * N, cons, _sym_prev(N, cons, rst_on or fin_on), st, max_st, lambda v: (not rst_on or all(not (v[i] & 4) for i in range(N) if i != last)) and blok(v)):
        if (ord_ := find_order([v & 1 for v in vals[:n]], [int(bool(v & 16)) for v in vals[:n]], [v & 1 for v in vals[n:]], [int(bool(v & 16)) for v in vals[n:]], sec, lst, fin_on)) is not None: return "OK", vals, ord_
    return ("UNDECIDED" if st[1] else "IMPOSSIBLE"), None, None
def _no_zero(cons):
    """the same constraints when no value is 0: the running smallest is the smallest; the first value that is not 0 is the first one"""
    out = []
    for sel, sm, c0, c1, bm, un, col in cons:
        if sm in (ORDER_SUMS[0], "least not 0"): sm, un = "min", None
        elif sm == ORDER_SUMS[1] and un is None: sel, sm = sel[:1], "sum"
        out.append((sel, sm, c0, c1, bm, un, col))
    return out
def _by_moments(plans, N, fill, max_st):
    """(values, True) | (None, True) = proven impossible | (None, False) = not covered or step limit"""
    if plans is None: return None, False
    proven = True
    for plan in plans:
        buf, res = [fill] * N, []
        for sel, args in plan:
            ms, mv = momsolve.moments(*args, max_st); res.append(ms)
            if ms == "OK":
                for i, v in zip(sel, mv): buf[i] = v
            if ms == "NONE": break
        if res and all(x == "OK" for x in res): return buf, True
        proven &= "NONE" in res
    return None, proven
LIMITS = []      # time limits of the recorder, set by solve()
def _solve_core(rules, blanks, end_r, row, max_p, max_st, rng):
    handled = {c: r for c, r in rules.items() if r[1] == "every packet" and r[0] in SIDES and r[2] in POSITIONS and ((r[4] in SUMMARIES and (r[3] in DEFAULT_RANGES or r[3] in FLAG_BITS)) or timesolve.is_time_rule(r))}
    nh = [c for c in rules if c not in handled]
    one_s, one_o = [(c, r) for c, r in handled.items() if r[3] == "one" and r[4] == "sum"], [(c, r) for c, r in handled.items() if r[3] == "one" and r[4] != "sum"]
    st_c, nms, rsn = infer_counts(one_s, blanks, row, max_p)
    if st_c != "OK": return st_c, [], ([c for c, _ in one_s] if st_c == "IMPOSSIBLE" else []), rsn, nh
    saw_und, fail_cols, last_rsn = False, {c for c, _ in one_s}, "no feasible assignment"
    for n, m in nms:
        if (bad := [c for c, (sd, _, p, _, sm) in one_o if not matches(_summary([1] * len(sel_idx(["c"] * n + ["s"] * m, "c" if sd == "client" else ("s" if sd == "server" else "both sides"), p)), sm, blanks.get(c)), row.get(c))]):
            fail_cols.update(bad); last_rsn = "one rule mismatch"; continue
        by_f, fl_r, b_r = {}, [(c, r) for c, r in handled.items() if r[3] == "flags"], [(c, r) for c, r in handled.items() if r[3] in FLAG_BITS]
        for c, r in handled.items():
            if r[3] not in ("one", "flags") and r[3] not in FLAG_BITS and not timesolve.is_time_rule(r): by_f.setdefault(r[3], []).append((c, r))
        for sec, lst in _side_pairs(n, m):
            p_und, p_imp, fvals = False, False, {}
            for fn, flist in by_f.items():
                cons, st, (lf_, hf_) = _build_cons(flist, blanks, row, n, m, sec, lst), [0, False], rng.get(fn, DEFAULT_RANGES[fn])
                sol = None
                for low in ([lf_] if lf_ >= 1 or hf_ < 1 else [1, lf_]):      # first try values that are not 0, then the whole range
                    if cons is None: break
                    st, cs = [0, False], _no_zero(cons) if low >= 1 else cons
                    sol, proven = (None, False) if any(c[1] == "least not 0" for c in cs) else _by_moments(momsolve.plug(cs, n, m, low, hf_), n + m, low, max_st)
                    if sol is None and not proven:
                        sol = next(_iter_field([low] * (n + m), [hf_] * (n + m), cs, _sym_prev(n + m, cs), st, max_st, _lok(cons, n, m, sec, lst, row, blanks)), None)
                    if sol is not None: break
                if sol is None:
                    if st[1]: p_und, last_rsn = True, f"{fn} step limit"
                    else: p_imp, last_rsn = True, f"{fn} impossible"; fail_cols.update(c for c, _ in flist)
                else: fvals[fn] = sol
            st = [0, False]; fst, fl_sol, ord_ = _solve_flags(fl_r, b_r, blanks, row, n, m, sec, lst, end_r, rng, st, max_st)
            if fst == "UNDECIDED": p_und, last_rsn = True, "flags step limit"
            elif fst == "IMPOSSIBLE": p_imp, last_rsn = True, "flags impossible"; fail_cols.update(c for c, _ in fl_r + b_r)
            if p_imp: continue
            if p_und: saw_und = True; continue
            ci = si = 0; pkts = []
            for sd in ord_:
                ix = ci if not sd else n + si; ci, si = ci + (not sd), si + sd
                pk = {"side": "client" if not sd else "server", "flags": fl_sol[ix], **{fn: (fvals[fn][ix] if fn in fvals else rng.get(fn, DEFAULT_RANGES[fn])[0]) for fn in DEFAULT_RANGES if fn not in ("one", "flags")}}
                pkts.append(pk)
            if all(matches(eval_rule(pkts, r, blanks.get(c)), row.get(c)) for c, r in handled.items() if not timesolve.is_time_rule(r)):
                e = ends([(p["side"], p["flags"]) for p in pkts], end_r); assert e is None or e == len(pkts) - 1
                pbs = {"client": [p for p in pkts if p["side"] == "client"], "server": [p for p in pkts if p["side"] == "server"]}
                tr = timesolve.place(pbs, [p["side"] for p in pkts], handled, blanks, end_r, row, 200, 0, LIMITS)
                if tr[0] == "OK":
                    pkts = tr[1]
                    if all(matches(eval_rule(pkts, r, blanks.get(c)), row.get(c)) for c, r in handled.items()):
                        e = ends([(p["side"], p["flags"]) for p in pkts], end_r); assert e is None or e == len(pkts) - 1
                        return "BUILT", pkts, [], "ok", nh
                    saw_und, last_rsn = True, "time rule mismatch"; continue
                if tr[0] == "LIMIT": saw_und, last_rsn = True, "time limit"; continue
                last_rsn = tr[1]; fail_cols.update(tr[2]); continue
            saw_und, last_rsn = True, "order coupling"
    return ("UNDECIDED" if saw_und else "IMPOSSIBLE"), [], ([] if saw_und else sorted(fail_cols)), last_rsn, nh
def _find_mus(cols, is_unsat):
    for c in cols:
        if is_unsat([c]): return [c]
    if len(cols) <= 12:
        for i in range(len(cols)):
            for j in range(i + 1, len(cols)):
                if is_unsat([cols[i], cols[j]]): return [cols[i], cols[j]]
    cur = list(cols)
    for c in cols:
        if is_unsat(tr := [x for x in cur if x != c]): cur = tr
    return cur
def solve(rules, blanks, end_rule, row, max_packets=20, max_steps=200000, ranges=None, limits=()):
    LIMITS[:] = limits
    assert all(v is None or v == v for v in row.values()), "a blank cell must be None, not nan"
    rng = {**DEFAULT_RANGES, **(ranges or {})}
    st, pkts, cols, rsn, nh = _solve_core(rules, blanks, end_rule, row, max_packets, max_steps, rng)
    if st == "IMPOSSIBLE": cols = _find_mus(cols, lambda sub: _solve_core({c: rules[c] for c in sub}, blanks, end_rule, row, max_packets, max_steps, rng)[0] == "IMPOSSIBLE")
    if st == "BUILT":
        for c, r in rules.items():
            if c not in nh: assert matches(eval_rule(pkts, r, blanks.get(c)), row.get(c)), c
    return {"status": st, "packets": pkts, "columns": cols, "reason": rsn, "not_handled": nh}
def _orders(rc, rs):
    if not rc and not rs: yield []
    if rc: yield from (["client"] + t for t in _orders(rc - 1, rs))
    if rs: yield from (["server"] + t for t in _orders(rc, rs - 1))
def _bf(rules, blanks, row, n, m, lo, hi):
    for ord_ in _orders(n - 1, m):
        sides = ["client"] + ord_
        def rec(i, pkts): return all(matches(eval_rule(pkts, r, blanks.get(c)), row.get(c)) for c, r in rules.items()) if i == n + m else any(rec(i + 1, pkts + [{"side": sides[i], "TTL": v, "flags": 0}]) for v in range(lo, hi + 1))
        if rec(0, []): return True
    return False
def selftest(seed, part="ab", n=300, steps=1500):
    rng, ca, cb, vals = random.Random(seed), {}, {}, list(DEFAULT_RANGES) + list(FLAG_BITS)
    for _ in range(n if "a" in part else 0):
        N, er = rng.randint(1, 8), (rng.choice([False, True]), rng.choice([False, True]))
        sides = ["client"] + [rng.choice(["client", "server"]) for _ in range(N - 1)]
        while True:
            fls = [rng.randint(0, 255) & (~4 if (er[0] and i < N - 1) else 255) & (~1 if (er[1] and rng.random() < 0.6) else 255) for i in range(N)]
            if (e := ends(list(zip(sides, fls)), er)) is None or e == N - 1: break
        pkts = [{"side": sides[i], "flags": fls[i], "TTL": rng.randint(0, 255), "window": rng.randint(0, 65535), "TOS byte": rng.randint(0, 255), "IP length": rng.randint(40, 1500), "arrival ms": rng.randint(0, 10000)} for i in range(N)]
        rules = {"cn": ("client", "every packet", "all", "one", "sum"), "sm": ("server", "every packet", "all", "one", "sum")}
        for j in range(8): v = rng.choice(vals); rules[f"r{j}"] = (rng.choice(SIDES), "every packet", rng.choice(POSITIONS), v, "OR" if (v == "flags" and rng.random() < 0.8) else rng.choice(SUMMARIES))
        blanks = {c: rng.choice([None, (0,), (1,), (0, 1)]) for c, r in rules.items() if r[4] in BLANK_SUMS and c not in ("cn", "sm")}
        row = {c: eval_rule(pkts, r, blanks.get(c)) for c, r in rules.items()}; res = solve(rules, blanks, er, row, max_steps=steps)
        assert res["status"] != "IMPOSSIBLE", (seed, rules, row, res)
        if res["status"] == "BUILT":
            assert all(matches(eval_rule(res["packets"], r, blanks.get(c)), row[c]) for c, r in rules.items())
            assert (e := ends([(p["side"], p["flags"]) for p in res["packets"]], er)) is None or e == len(res["packets"]) - 1
        ca[res["status"]] = ca.get(res["status"], 0) + 1
    for _ in range(n if "b" in part else 0):
        N = rng.randint(1, 4); sides = ["client"] + [rng.choice(["client", "server"]) for _ in range(N - 1)]; n, m = sides.count("client"), sides.count("server")
        pkts = [{"side": sides[i], "flags": 0, "TTL": rng.randint(0, 3)} for i in range(N)]
        rules = {"cn": ("client", "every packet", "all", "one", "sum"), "sm": ("server", "every packet", "all", "one", "sum"), **{f"r{j}": (rng.choice(SIDES), "every packet", rng.choice(POSITIONS), "TTL", rng.choice(SUMMARIES)) for j in range(5)}}
        blanks = {c: rng.choice([None, (0,), (1,), (0, 1)]) for c, r in rules.items() if r[4] in BLANK_SUMS and c not in ("cn", "sm")}
        row = {c: eval_rule(pkts, r, blanks.get(c)) for c, r in rules.items()}; mc = f"r{rng.randrange(5)}"
        row[mc] = rng.choice([0, 1, 2, 3, None, (row[mc] or 0) + 0.5, (row[mc] or 0) + 1]); res = solve(rules, blanks, (False, False), row, ranges={"TTL": (0, 3)})
        bf = _bf(rules, blanks, row, n, m, 0, 3); assert res["status"] in ("BUILT", "IMPOSSIBLE") and (res["status"] == "BUILT") == bf, (res, bf, rules, row)
        if res["status"] == "IMPOSSIBLE": assert res["columns"] and solve({c: rules[c] for c in res["columns"]}, blanks, (False, False), row, ranges={"TTL": (0, 3)})["status"] == "IMPOSSIBLE"
        cb[res["status"]] = cb.get(res["status"], 0) + 1
    print("a:", ca, "b:", cb)
if __name__ == "__main__" and len(sys.argv) >= 3 and sys.argv[1] == "test": selftest(int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "ab", int(sys.argv[4]) if len(sys.argv) > 4 else 300)
