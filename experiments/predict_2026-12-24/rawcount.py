"""Raw-packet counts of a slice, no recorder. Flows = the battery's own rule (TCP, started inside, four or more client packets). usage: rawcount.py CAP CLIENT_PREFIX REC_DIR"""
import sys, collections, os; cap, who, rec = sys.argv[1:4]; sys.path.insert(0, rec); import pcapedit as pe
C = collections.Counter; F = {}
for p, f, _ in pe.walk(cap):
    if p.proto == 6 and f.src.startswith(who): F.setdefault(id(f), (f, []))[1].append(p)
B = []; T = collections.defaultdict(list)
for f, v in F.values():
    v.sort(key=lambda x: x.t); T[tuple(sorted(((f.src, f.sport), (f.dst, f.dport))))].append((v[0].t, v[-1].t)); own = [x for x in v if x.src == f.src and x.sport == f.sport]
    if len(own) >= 4: B.append(own)
j = {g: sum(a - max(z for _, z in L[:i + 1]) <= g for L in map(sorted, T.values()) for i, (a, _) in enumerate(L[1:])) for g in (5, 8, 60)}
n = len(B); print(os.path.basename(cap), "| battery flows", n, "| clients", len({o[0].src for o in B}), "| start TTL", dict(C(o[0].ttl for o in B).most_common(4)), "| first is SYN", sum(o[0].flags & 0x12 == 2 for o in B),
  "| window: first is the largest", sum(o[0].win == max(x.win for x in o) for o in B), "only packet 2 or later", sum(o[0].win < max(x.win for x in o) for o in B), "first windows", len({o[0].win for o in B}),
  "| TTL varies", sum(len({x.ttl for x in o}) > 1 for o in B), "| longer than 120 s", sum(o[-1].t - o[0].t > 120 for o in B), "| flows joined at pause", j)
