"""After the GeNIS verdict, exploratory: is packet 2's window the largest, and how many attacker flows reuse an address and port pair? usage: why.py CAP ATTACKER"""
import sys, struct, collections; sys.path.insert(0, sys.argv[3]); import pcapedit as pe
cap, who = sys.argv[1:3]; b = open(cap, "rb").read(); F = {}
for p, f, _ in pe.walk(cap):
    if p.proto == 6 and p.src == who and f.src == who and p.sport == f.sport: F.setdefault(id(f), (f, []))[1].append((struct.unpack_from("!H", b, p.ip + (b[p.ip] & 15) * 4 + 14)[0], p.ttl))
v = [(f, w) for f, w in F.values() if len(w) >= 4]; allk = collections.Counter((f.dst, f.sport, f.dport) for f, _ in F.values()); later = 0; seen = set()
for f, w in sorted(F.values(), key=lambda x: x[0].t0): k = (f.dst, f.sport, f.dport); later += k in seen and len(w) >= 4; seen.add(k)
print(cap.rsplit("/", 1)[-1], "flows", len(v), "| packet 2 holds the largest window", sum(w[1][0] >= max(x[0] for x in w) for _, w in v), "| packet 1 does", sum(w[0][0] >= max(x[0] for x in w) for _, w in v), "| flows whose address and port pair was used before", later, "| TTL values", collections.Counter(x[1] for _, w in v for x in w).most_common(3))
