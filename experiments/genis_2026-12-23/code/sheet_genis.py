"""Data sheet of one classic capture before any edit: flows the attacker starts, their packets, TTL, window, repeated packets. usage: sheet_genis.py CAP ATTACKER"""
import collections, struct, sys; sys.path.insert(0, sys.argv[3]); import pcapedit as pe
C = collections.Counter; cap, who = sys.argv[1:3]; flows, seen, rep, n = {}, C(), 0, 0; prev = collections.deque(maxlen=50); b = open(cap, "rb").read()
for p, f, _ in pe.walk(cap):
    n += 1; L = struct.unpack_from("!H", b, p.ip + 2)[0]; k = b[p.ip:p.ip + 8] + b[p.ip + 9:p.ip + 10] + b[p.ip + 12:p.ip + min(L, 80)]; rep += k in prev; prev.append(k)
    if f.src == who and p.src == who and p.sport == f.sport: flows.setdefault(id(f), [f, p.proto, 0, p.ttl, struct.unpack_from("!H", b, p.ip + (b[p.ip] & 15) * 4 + 14)[0] if p.proto == 6 else None])[2] += 1
v = list(flows.values()); t = [x for x in v if x[1] == 6]
print(cap.rsplit("/", 1)[-1], "| IP packets", n, "| same packet again within 50", rep, "| flows the attacker starts", len(v), "TCP", len(t), "with 4 or more own packets", sum(x[2] >= 4 for x in t), "| first TTL", C(x[3] for x in t).most_common(3), "| first window", C(x[4] for x in t).most_common(3), "| ports", C(x[0].dport for x in t).most_common(4))
