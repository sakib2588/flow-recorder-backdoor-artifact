"""Measure how nProbe (v11.2.261008, our invocation in recorder.py) behaves on a recorded table, read only. Answers: do the -t 120 / -d 60 timeouts
apply under --dont-reforge-timestamps; how are attacker flows oriented; when are the 3WH latency fields zero; what does ICMP_TYPE hold on TCP rows.
usage: nprobe_facts.py TABLE.npz [ATTACKER_PREFIX]   (a raw recorder table with addresses, as saved by record_all.save)"""
import json, sys, numpy as np
z = np.load(sys.argv[1], allow_pickle=True); att = sys.argv[2] if len(sys.argv) > 2 else None; g = lambda k: np.asarray(z[k]) if k in z.files else None
P = g("PROTOCOL").astype(float); tcp = P == 6; out = {"table": sys.argv[1], "rows": int(len(P)), "tcp_rows": int(tcp.sum())}
dur = g("FLOW_DURATION_MILLISECONDS")
if dur is None and g("FLOW_END_MILLISECONDS") is not None: dur = g("FLOW_END_MILLISECONDS").astype(float) - g("FLOW_START_MILLISECONDS").astype(float)
dur = dur.astype(float); out["duration_s"] = {"max": float(dur.max() / 1000), "p99": float(np.percentile(dur, 99) / 1000), "share_over_120s": float((dur > 120000).mean()), "share_over_600s": float((dur > 600000).mean())}
cf, sf = g("CLIENT_TCP_FLAGS"), g("SERVER_TCP_FLAGS")
if g("CLIENT_NW_LATENCY_MS") is not None and cf is not None:
    lat = g("CLIENT_NW_LATENCY_MS").astype(float); cf, sf = cf.astype(int), sf.astype(int); syn, ack = 0x02, 0x10
    full = (cf & syn > 0) & (sf & syn > 0) & (sf & ack > 0) & (cf & ack > 0)        # client sent SYN and ACK, server sent SYN+ACK: a handshake was seen
    zero = (lat == 0) & tcp
    out["latency_zero"] = {"tcp_zero_share": float(zero[tcp].mean()), "zero_with_handshake_flags": int((zero & full).sum()), "zero_without_handshake_flags": int((zero & ~full).sum()),
                           "nonzero_without_handshake_flags": int((~zero & tcp & ~full).sum()), "share_of_zero_explained_by_missing_handshake": float((zero & ~full).sum() / max(zero.sum(), 1)),
                           "zero_with_handshake_and_client_cwr": int((zero & full & (cf & 0x80 > 0)).sum()), "zero_with_handshake_and_client_psh": int((zero & full & (cf & 0x08 > 0)).sum())}
it = g("ICMP_TYPE")
if it is not None: v = it.astype(float); out["icmp_type_on_tcp"] = {"nonzero_share": float((v[tcp] != 0).mean()), "top": {str(int(a)): int(b) for a, b in zip(*np.unique(v[tcp & (v != 0)], return_counts=True))} if (tcp & (v != 0)).any() else {}}
if att and g("IPV4_SRC_ADDR") is not None:
    s, d = g("IPV4_SRC_ADDR").astype(str), g("IPV4_DST_ADDR").astype(str); a_src, a_dst = np.char.startswith(s, att) & tcp, np.char.startswith(d, att) & tcp
    out["attacker_tcp_orientation"] = {"attacker_as_source": int(a_src.sum()), "attacker_as_destination": int(a_dst.sum())}
    if cf is not None: out["attacker_as_destination_with_client_syn"] = int((a_dst & (cf & 0x02 > 0)).sum())
print(json.dumps(out, indent=1))
