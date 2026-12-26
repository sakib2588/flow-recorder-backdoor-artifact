"""Raw counts of a slice with the battery's own flow reader. No edit, no recorder. usage: raw.py RECDIR SLICE.pcap..."""
import sys, collections as c; sys.path.insert(0, sys.argv[1]); import pcapedit as pe
for f in sys.argv[2:]:
    F = {}; back = 0; last = 0
    for p, g, new in pe.walk(f):
        back += p.t < last; last = p.t
        if p.proto != 6: continue
        v = F.setdefault(id(g), [g, 0, None, set(), p.flags & 18 == 2, p.ttl]); 
        if p.src == g.src and p.sport == g.sport: v[1] += 1; v[3].add(p.ttl)
    b = [v for v in F.values() if v[1] >= 4]
    print(f.split("/")[-1], "TCP flows", len(F), "with four or more client packets", len(b), "| of these: begin with a SYN", sum(v[4] for v in b), ", no packet back", sum(v[0].n_in == 0 for v in b), ", client TTL varies", sum(len(v[3]) > 1 for v in b), ", first TTL", c.Counter(v[5] for v in b).most_common(6), "different", len({v[5] for v in b}), "| packets running back", back)
