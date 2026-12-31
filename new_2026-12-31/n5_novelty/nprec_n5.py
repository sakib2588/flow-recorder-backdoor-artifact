"""Record named captures with nProbe. Run on the PC only. Folder is argv[1]; tags follow."""
import json
import os
import sys

os.environ["NPROBE_COLUMNS"] = (
    "IPV4_SRC_ADDR IPV4_DST_ADDR L4_SRC_PORT L4_DST_PORT PROTOCOL IN_BYTES IN_PKTS OUT_BYTES OUT_PKTS "
    "TCP_FLAGS CLIENT_TCP_FLAGS SERVER_TCP_FLAGS MIN_TTL MAX_TTL LONGEST_FLOW_PKT SHORTEST_FLOW_PKT "
    "MIN_IP_PKT_LEN MAX_IP_PKT_LEN TCP_WIN_MAX_IN TCP_WIN_MAX_OUT TCP_WIN_MIN_IN TCP_WIN_MIN_OUT "
    "SRC_TOS DST_TOS RETRANSMITTED_IN_PKTS RETRANSMITTED_OUT_PKTS CLIENT_NW_LATENCY_MS SERVER_NW_LATENCY_MS "
    "ICMP_TYPE ICMP_IPV4_TYPE FLOW_START_MILLISECONDS FLOW_END_MILLISECONDS"
)
D = sys.argv[1]
sys.path.insert(0, D)
import recorder as r

r.wake()
for t in sys.argv[2:]:
    c = r.columns(r.record(f"{D}/{t}.pcap", f"{D}/o_{t}", floor_mb=2500))
    n = len(c["L4_SRC_PORT"])
    json.dump([{k: c[k][i] for k in c} for i in range(n)], open(f"{D}/np_{t}.json", "w"))
    print(t, n, flush=True)
