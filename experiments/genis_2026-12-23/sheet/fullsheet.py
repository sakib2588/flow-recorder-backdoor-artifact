"""Full data sheet of an untouched capture, attacker TCP flows with four or more own packets, the flows of the edit battery. Reading only.
usage: fullsheet.py CAP ATTACKER_PREFIX OUT.json"""
import collections, json, os, struct, sys; sys.path.insert(0, os.environ["REC"]); import pcapedit as pe
import numpy as np
C = collections.Counter; cap, who, out = sys.argv[1:4]; b = open(cap, "rb").read(); F = {}; last = 0; tuples = collections.defaultdict(list)
for p, f, _ in pe.walk(cap):
    last = max(last, p.t)
    if p.proto != 6: continue
    o = p.ip + (b[p.ip] & 15) * 4; F.setdefault(id(f), (f, []))[1].append((p.t, p.ip, p.src == f.src and p.sport == f.sport, p.ttl, struct.unpack_from("!H", b, o + 14)[0], b[o + 13], b[o + 4:o + 12], p.size))
allv = [(f, sorted(v)) for f, v in F.values()]; mine = [(f, v) for f, v in allv if f.src.startswith(who)]
for f, v in sorted(mine, key=lambda x: x[1][0][0]): tuples[(f.src, f.dst, f.sport, f.dport)].append((v[0][0], v[-1][0], id(f)))
prev = {}
for k, L in tuples.items():
    for a, c in zip(L, L[1:]): prev[c[2]] = c[0] - a[1]
S = [(f, v, [x for x in v if x[2]], [x for x in v if not x[2]]) for f, v in mine]; S = [s for s in S if len(s[2]) >= 4]; n = len(S)
q = lambda x: [round(float(np.percentile(x, k)), 4) for k in (10, 50, 90)] if len(x) else None; sh = lambda g: round(sum(map(bool, g)) / n, 4)
flag = lambda x, m: bool(x[5] & m); W1 = [s[2][0][4] for s in S]; M = [max(x[4] for x in s[2]) for s in S]
r = dict(capture=os.path.basename(cap), attacker_tcp_flows=len(mine), battery_flows=n, span_s=round(last - min(v[0][0] for _, v in allv), 1), flows_per_s=round(n / (max(s[1][0][0] for s in S) - min(s[1][0][0] for s in S)), 3),
 own_packets_p10_50_90=q([len(s[2]) for s in S]), server_packets=q([len(s[3]) for s in S]), duration_s=q([s[1][-1][0] - s[1][0][0] for s in S]), exactly_4_own=sh(len(s[2]) == 4 for s in S),
 longest_gap_over_60s=sh(max(c[0] - a[0] for a, c in zip(s[1], s[1][1:])) > 60 for s in S), longer_than_120s=sh(s[1][-1][0] - s[1][0][0] > 120 for s in S),
 starts_with_syn=sh(flag(s[2][0], 2) and not flag(s[2][0], 16) for s in S), packet2_is_pure_ack=sh(s[2][1][5] & 0x3f == 16 for s in S), packet2_flags=C(hex(s[2][1][5]) for s in S).most_common(4), repeated_syn=sh(sum(flag(x, 2) for x in s[2]) > 1 for s in S),
 no_reply=sh(not s[3] for s in S), client_fin=sh(any(flag(x, 1) for x in s[2]) for s in S), client_rst=sh(any(flag(x, 4) for x in s[2]) for s in S), server_rst=sh(any(flag(x, 4) for x in s[3]) for s in S), no_end=sh(not any(x[5] & 5 for x in s[1]) for s in S), last_client_is_rst=sh(flag(s[2][-1], 4) for s in S), last_client_window_zero=sh(s[2][-1][4] == 0 for s in S),
 resent_client_segment=sh(len({(x[6], x[7], x[5]) for x in s[2]}) < len(s[2]) for s in S),
 client_ttl=C(x[3] for s in S for x in s[2]).most_common(4), ttl_varies_in_flow=sh(len({x[3] for x in s[2]}) > 1 for s in S), server_ttl=C(x[3] for s in S for x in s[3]).most_common(4),
 first_window=C(W1).most_common(4), second_window=C(s[2][1][4] for s in S).most_common(4), first_is_largest_window=sh(a == m for a, m in zip(W1, M)), second_is_largest_window=sh(s[2][1][4] == m for s, m in zip(S, M)), last_is_largest_window=sh(s[2][-1][4] == m for s, m in zip(S, M)), window_constant=sh(len({x[4] for x in s[2]}) == 1 for s in S),
 tuple_used_before=sh(id(s[0]) in prev for s in S), reused_within_60s=sh(prev.get(id(s[0]), 1e9) <= 60 for s in S), reuse_gap_s=q([prev[id(s[0])] for s in S if id(s[0]) in prev]), source_ports=len({s[0].sport for s in S}), server_ports=C(s[0].dport for s in S).most_common(4), servers=len({s[0].dst for s in S}),
 other_tcp_flows=len(allv) - len(mine), short_attacker_flows=C(sum(x[2] for x in v) for _, v in mine if sum(x[2] for x in v) < 4))
json.dump(r, open(out, "w"), indent=1); print("done", r["capture"], n)
