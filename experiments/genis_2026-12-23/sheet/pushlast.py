"""Exact reachable records for the push edit on the last packet: battery flows whose last client packet has no PSH, and the joined records (pause g) that hold at least one of them."""
import collections, os, struct, sys; sys.path.insert(0, os.environ["REC"]); import pcapedit as pe
cap, who = sys.argv[1:3]; b = open(cap, "rb").read(); F = {}
for p, f, _ in pe.walk(cap):
    if p.proto == 6 and f.src.startswith(who): F.setdefault(id(f), (f, []))[1].append((p.t, p.ip, p.src == f.src and p.sport == f.sport, b[p.ip + (b[p.ip] & 15) * 4 + 13]))
T = collections.defaultdict(list); ed = 0
for f, v in F.values():
    v.sort(); c = [x for x in v if x[2]]; e = len(c) >= 4 and not c[-1][3] & 8; ed += e; T[tuple(sorted(((f.src, f.sport), (f.dst, f.dport))))].append((v[0][0], v[-1][0], e))
r = 0
for L in map(sorted, T.values()):
    end = None; hit = False
    for a, z, e in L:
        if end is not None and a - end > 60: r += hit; hit = False
        hit |= e; end = z if end is None else max(end, z)
    r += hit
print(os.path.basename(cap), "edited flows", ed, "records that hold one, pause 60 s", r)
