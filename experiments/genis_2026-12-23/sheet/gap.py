"""Which pause between two connections on the same address and port pair explains the joined nProbe records? One threshold for all captures. Counts battery flows whose pair was used before with a pause below g."""
import collections, os, sys; sys.path.insert(0, os.environ["REC"]); import pcapedit as pe
cap, who = sys.argv[1:3]; F = {}
for p, f, _ in pe.walk(cap):
    if p.proto == 6 and f.src.startswith(who): F.setdefault(id(f), (f, []))[1].append((p.t, p.src == f.src and p.sport == f.sport))
T = collections.defaultdict(list)
for f, v in F.values(): v.sort(); T[(f.src, f.dst, f.sport, f.dport)].append((v[0][0], v[-1][0], sum(x[1] for x in v) >= 4))
gaps = [(b[0] - a[1], a[2], b[2]) for L in map(sorted, T.values()) for a, b in zip(L, L[1:])]
g4 = sorted(g for g, a, b in gaps if b)
print(os.path.basename(cap), "reused", len(gaps), "battery flows reused", len(g4), "| under g:", {g: sum(x <= g for x in g4) for g in (1, 2, 4, 5, 6, 8, 10, 11, 12, 15, 20, 30, 45, 60, 65, 120)})
