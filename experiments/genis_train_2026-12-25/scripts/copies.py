"""Exact repeats: same IP header (without TTL and checksum), ports, sequence and length within the last 200 packets. Also gaps inside attacker flows. usage: copies.py DIR CAP..."""
import sys, os, struct, collections; sys.path.insert(0, sys.argv[1]); import pcapedit as pe
for cap in sys.argv[2:]:
    prev = collections.OrderedDict(); n = rep = 0; ttl2 = 0; id0 = 0; who = collections.Counter()
    for m, t, d, c, size, link in pe.frames(cap):
        ip = d + {1: 14, 113: 16, 101: 0, 276: 20}[link]
        if m[ip] >> 4 != 4 or m[ip + 9] != 6: continue
        n += 1; L = struct.unpack_from("!H", m, ip + 2)[0]; id0 += m[ip + 4:ip + 6] == b"\0\0"; k = bytes(m[ip:ip + 8] + m[ip + 9:ip + 10] + m[ip + 12:ip + min(L, 60)])
        if k in prev: rep += 1; ttl2 += prev[k] != m[ip + 8]; who[".".join(map(str, m[ip + 12:ip + 16]))] += 1
        prev[k] = m[ip + 8]
        if len(prev) > 200: prev.popitem(last=False)
    print(os.path.basename(cap), "TCP", n, "exact repeats", rep, "with another TTL", ttl2, "IP id zero", id0, who.most_common(3), flush=True)
