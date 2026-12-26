"""Exploratory, after the verdict. Per capture: battery flows whose pair was last used at most g seconds before by another battery flow (joined pairs), for a grid of g. Also exact copies of a packet, with the same or another TTL."""
import collections, json, os, struct, sys; sys.path.insert(0, os.environ["REC"]); import pcapedit as pe
cap, who, out = sys.argv[1:4]; b = open(cap, "rb").read(); F = {}; seen = {}; same = other = 0
for p, f, _ in pe.walk(cap):
    if p.proto != 6: continue
    o = p.ip + (b[p.ip] & 15) * 4; k = (p.src, p.dst, p.sport, p.dport, b[p.ip + 4:p.ip + 6], b[o + 4:o + 14], p.size)
    if k in seen and p.t - seen[k][0] < 1: same += seen[k][1] == p.ttl; other += seen[k][1] != p.ttl
    seen[k] = (p.t, p.ttl)
    if f.src.startswith(who): F.setdefault(id(f), (f, []))[1].append((p.t, p.src == f.src and p.sport == f.sport))
T = collections.defaultdict(list)
for f, v in F.values(): v.sort(); T[tuple(sorted(((f.src, f.sport), (f.dst, f.dport))))].append((v[0][0], v[-1][0], sum(x[1] for x in v) >= 4))
r = {}
for g in [x / 2 for x in range(0, 141)]:
    n = 0
    for L in map(sorted, T.values()):
        group = 0; end = None
        for a, z, big in L:
            if end is not None and a - end > g: n += max(group - 1, 0); group = 0
            group += big; end = z if end is None else max(end, z)
        n += max(group - 1, 0)
    r[g] = n
json.dump(dict(joined=r, copies_same_ttl=same, copies_other_ttl=other), open(out, "w")); print(os.path.basename(cap), "copies of a packet within 1 s, same TTL", same, "other TTL", other)
