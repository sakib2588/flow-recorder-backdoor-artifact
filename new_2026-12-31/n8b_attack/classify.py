"""Replay near.py 3000 1 from its recorded base table and class the rows my search found impossible. Records nothing."""
import csv, json, random, collections
from common import *
import mysearch as ms, near
G = random.Random(1); conns = {k: near.conn(G, k) for k in range(1500)}
back = {addr(k): k for k in conns}; by = collections.defaultdict(list)
for r in csv.DictReader(open(H / "work/near_3000_1_base_rec/o.csv")):
    c = (r["sourceIPAddress"], int(r["sourceTransportPort"]))
    if c not in back: c = (r["destinationIPAddress"], int(r["destinationTransportPort"]))
    by[back[c]].append(r)
COLS = [l.split()[0] for l in open(H / "snap/auto/r3/goflows.txt") if " FOUND " in l]
base = [{c: num(r[c]) for c in COLS} for k in sorted(by) for r in by[k] if len(by[k]) == 1]
base = [r for r in base if 6 <= r["apply(packetTotalCount,forward)"] + r["apply(packetTotalCount,backward)"] <= 40]
for r in base[:1000]: ms.decide(r, G)
Q, seen = [], set()
while len(Q) < 3000:
    x = near.near(G, G.choice(base))
    if x and tuple(x[0].values()) not in seen: seen.add(tuple(x[0].values())); Q.append(x[0])
T = collections.Counter(); feas = 0
for row in Q:
    st, info = ms.decide(row, G)
    if st == "FEASIBLE": feas += 1; continue
    if info == "time": T["duration does not fit"] += 1; continue
    name, d = info.split()
    k = int(row[f"apply(packetTotalCount,{d})"]) - (name == "gaps"); p = f"apply(%s({'_interPacketTimeSeconds' if name == 'gaps' else name}),{d})"
    lo, hi, S, sd = round(row[p % "min"]), round(row[p % "max"]), round(row[p % "mean"] * k), row[p % "stdev"]
    q = round((sd * sd * k * (k - 1) + S * S) / k)
    if (q - S) % 2: T["odd/even rule"] += 1; continue
    n, t, u = k - 2, S - lo - hi, q - lo * lo - hi * hi
    def bounds():
        if n <= 0: return t == 0 and u == 0
        if not n * lo <= t <= n * hi: return False
        a, m = divmod(t, n); mn = (n - m) * a * a + m * (a + 1) ** 2
        if hi == lo: mx = n * lo * lo
        else:
            h, m2 = divmod(t - n * lo, hi - lo); mx = h * hi * hi + (n - h - bool(m2)) * lo * lo + ((lo + m2) ** 2 if m2 else 0)
        return mn <= u <= mx
    T["needs search" if bounds() else "outside simple bounds"] += 1
res = dict(rows=len(Q), feasible=feas, impossible=dict(T)); json.dump(res, open(H / "classify.json", "w")); print(res)
