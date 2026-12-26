"""Data sheet of the GeNIS captures before any rule or edit. Reads only. usage: sheet.py PCAPEDIT_DIR CAPTURE..."""
import sys, os, collections, struct, time
sys.path.insert(0, sys.argv[1]); import pcapedit as pe
C = collections.Counter; ATT = {"192.168.132.99", "192.168.141.99"}
for cap in sys.argv[2:]:
    t0 = time.time(); F = {}; n = tcp = rep = 0; prev = collections.deque(maxlen=50); short = 0; last = -1; back = 0; first = None; per5 = C()
    m = None
    for p, f, _ in pe.walk(cap):
        n += 1; first = p.t if first is None else first; back += p.t < last; last = max(last, p.t)
        if p.proto != 6: continue
        tcp += 1; k = (p.src, p.dst, p.sport, p.dport, p.ttl, p.flags, p.win, p.size, round(p.t, 3)); rep += k in prev; prev.append(k)
        x = F.setdefault(id(f), [f, 0, None, set()])
        if p.src == f.src and p.sport == f.sport:
            x[1] += 1; x[3].add(p.ttl)
            if x[2] is None: x[2] = (p.ttl, p.win, p.flags); per5[int(p.t // 300)] += 1
    v = list(F.values()); a = [x for x in v if x[0].src in ATT]; b = [x for x in v if x[0].src not in ATT]
    print(f"\n== {os.path.basename(cap)} IP packets {n} TCP {tcp} near-copies {rep} back in time {back} hours {(last-first)/3600:.2f} start {time.strftime('%b %d %H:%M', time.gmtime(first))} UTC, {time.time()-t0:.0f} s")
    for name, w in (("attacker starts", a), ("others start", b)):
        if not w: continue
        two = [x for x in w if x[1] >= 2 and x[0].n_in + x[1] > 2]
        print(f"  {name}: TCP flows {len(w)}, 2+ own packets {sum(x[1]>=2 for x in w)}, first is SYN {sum(x[2] is not None and x[2][2] & 18 == 2 for x in w)}, 5-min blocks {len({int(x[0].t0//300) for x in w})}, more than one own TTL {sum(len(x[3])>1 for x in w)}")
        print("    first TTL", C(x[2][0] for x in w if x[2]).most_common(6), "own packets median", sorted(x[1] for x in w)[len(w)//2], "ports", C(x[0].dport for x in w).most_common(6), "senders", C(x[0].src for x in w).most_common(4))
