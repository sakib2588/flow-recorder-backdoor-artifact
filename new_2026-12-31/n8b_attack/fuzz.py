"""Attack A. fuzz.py [PER_SHAPE] [SEED]: real long connections, every row go-flows writes is writable; ask the frozen solver."""
import sys, json, random, time, collections
from common import *
F, S, R, P, A, U, E, C = 1, 2, 4, 8, 16, 32, 64, 128
M = 10**6
SHAPES = ("normal", "any flags", "fin without ending", "time edges", "extreme values", "many ties")

def conn(G, shape, start):
    n = G.randint(6, 40); side = [0] + [G.randint(0, 1) for _ in range(n - 1)]
    if shape == "normal":
        side[:3] = [0, 1, 0]
    pk = []
    base = {s: (G.randint(32, 128), G.randint(0, 2000)) for s in (0, 1)}
    for i, s in enumerate(side):
        ttl, win = base[s]; p = dict(side=s, ttl=max(1, ttl + G.choice((0, 0, 0, -1, 1))), len=G.choice((40, 40, 52, G.randint(40, 1500))), win=max(0, win + G.randint(-50, 50)), flags=A)
        if shape == "normal":
            p["flags"] = S if i == 0 else (S | A) if i == 1 else A | G.choice((0, 0, P))
        elif shape == "any flags":
            p["flags"] = (G.getrandbits(8) & ~R) | (R if G.random() < 0.02 else 0)
        elif shape == "fin without ending":
            mode = start % 3
            if mode == 0: p["flags"] = (F if G.random() < 0.8 else 0) | (A if G.random() < 0.6 else 0) if s == 0 else A      # one side only sends FIN
            elif mode == 1: p["flags"] = (F if G.random() < 0.7 else 0) | (P if G.random() < 0.3 else 0)                  # both FIN, never an ACK
            else: p["flags"] = G.choice((F, F | A, A, 0, S, P | A, U | A, E, C | A))
        elif shape == "extreme values":
            p.update(ttl=G.choice((0, 1, 255, G.randint(0, 255))), win=G.choice((0, 65535, 65534, G.randint(0, 65535))), len=G.choice((40, 41, 1500, G.randint(40, 1500))), flags=A | G.choice((0, P, C, S)))
            if G.random() < 0.04: p["len"] = G.choice((65535, 65534, G.randint(1501, 65535)))
        elif shape == "many ties":
            p.update(ttl=G.choice((64, 65)), len=G.choice((40, 41)), win=G.choice((0, 1)), flags=G.choice((A, A, A | P, 0)))
        pk.append(p)
    if shape == "normal":
        a, b = G.sample((0, 1), 2)
        pk += [dict(pk[0], side=a, flags=F | A), dict(pk[1], side=b, flags=F | A), dict(pk[0], side=a, flags=A)]
        pk = pk[-40:] if len(pk) > 40 else pk
        if G.random() < 0.2: pk[-1]["flags"] = R
    # times
    t = 1500000000 * M + start * 7919 + G.randrange(M); n = len(pk)
    if shape == "time edges":
        mode = start % 4
        if mode == 0: gaps = [G.choice((0, 1, M - 1, M, M + 1, 2 * M - 1, 2 * M, G.randrange(3 * M))) for _ in range(n - 1)]
        elif mode == 1: gaps = [G.choice((0, 0, M, G.randint(250, 299) * M + G.randrange(M), 299 * M + 999999)) if G.random() < 0.2 else G.randrange(2 * M) for _ in range(n - 1)]
        elif mode == 2:        # one side silent for over 300 s while the other keeps the flow alive
            quiet = G.randint(0, 1)
            for i, p in enumerate(pk): p["side"] = 1 - quiet
            pk[0]["side"] = 0; pk[1]["side"] = quiet; pk[-1]["side"] = quiet
            gaps = [G.randint(1, 40) * M + G.randrange(M) for _ in range(n - 1)]
            for i in G.sample(range(n - 1), min(4, n - 1)): gaps[i] = G.randint(150, 290) * M
        else:                  # close to the 1800 s limit of one row
            total = G.choice((1619, 1621, 1700, 1799)) * M + G.randrange(M); w = [G.random() + 0.3 for _ in range(n - 1)]; gaps = [min(int(total * x / sum(w)), 299 * M) for x in w]
    elif shape == "many ties": gaps = [G.choice((0, M, M, 2 * M)) for _ in range(n - 1)]
    else: gaps = [int(G.expovariate(1 / G.choice((0.001, 0.2, 2, 8))) * M) % (200 * M) for _ in range(n - 1)]
    seq = [G.getrandbits(32), G.getrandbits(32)]; true_seq = shape in ("normal", "extreme values") or G.random() < 0.5
    for i, p in enumerate(pk):
        p["us"] = t; t += gaps[i] if i < n - 1 else 0; s = p["side"]
        if true_seq: p["seq"], p["ack"] = seq[s], seq[1 - s] if p["flags"] & A else 0; seq[s] += p["len"] - 40 + bool(p["flags"] & F) + bool(p["flags"] & S)
        else: p["seq"], p["ack"] = G.getrandbits(32), G.getrandbits(32)
    return pk

if __name__ == "__main__":
    per = int(sys.argv[1]) if len(sys.argv) > 1 else 600; seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1; tag = f"fuzz_{per}_{seed}"
    t0 = time.time(); G = random.Random(seed); conns = {}; shape = {}
    for j, name in enumerate(SHAPES):
        for i in range(per): k = j * per + i; conns[k] = conn(G, name, k); shape[k] = name
    by = rows_of(conns, tag)
    from ask import many, COLS
    Q, seen, short, parts = [], set(), 0, collections.Counter()
    for k in sorted(by):
        for r in by[k]:
            row = {c: num(r[c]) for c in COLS}; n = int(row["apply(packetTotalCount,forward)"] or 0) + int(row["apply(packetTotalCount,backward)"] or 0)
            if not 6 <= n <= 40: short += 1; continue
            key = tuple(row.values())
            if key not in seen: seen.add(key); Q.append((k, len(by[k]), row, n))
    print(tag, "connections", len(conns), "rows written", sum(map(len, by.values())), "rows of 6-40 packets", len(Q), "outside", short, "sec", round(time.time() - t0), flush=True)
    O = many([q[2] for q in Q])
    T = collections.Counter((shape[k], o[0]) for (k, _, _, _), o in zip(Q, O))
    bad = [dict(conn=k, shape=shape[k], parts=np_, packets=n, status=o[0], why=o[1], row=row, sent=conns[k]) for (k, np_, row, n), o in zip(Q, O) if o[0] != "BUILT"]
    res = dict(tag=tag, connections=len(conns), rows_asked=len(Q), from_split_connections=sum(q[1] > 1 for q in Q), median_packets=sorted(q[3] for q in Q)[len(Q) // 2], over_20_packets=sum(q[3] > 20 for q in Q),
               table=[[*k, v] for k, v in sorted(T.items())], status=dict(collections.Counter(o[0] for o in O)), not_handled=sorted({c for o in O for c in o[4]}), slowest=round(max(o[3] for o in O), 1), seconds=round(time.time() - t0))
    json.dump(res, open(H / f"{tag}.json", "w"), indent=1); json.dump(bad[:300], open(H / f"work/{tag}_notbuilt.json", "w"))
    print(json.dumps(res)); print(collections.Counter((b["shape"], b["status"], b["why"][:90]) for b in bad).most_common(12))
