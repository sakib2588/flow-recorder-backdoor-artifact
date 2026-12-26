"""Which nProbe fields does each one-packet edit reach, with a WIDE template (the Enterprise build exports 427 fields; the tables so far used 46)?
For every capture of the battery folder (plain.pcap and one file per edit), record with the wide template, line rows up by flow key and start time,
and count per field the records that differ from plain. Writes nprobe_wide.json in the folder. usage: nprobe_wide.py BATTERY_DIR"""
import json, os, pathlib, sys
WIDE = """IPV4_SRC_ADDR IPV4_DST_ADDR L4_SRC_PORT L4_DST_PORT PROTOCOL IN_BYTES IN_PKTS OUT_BYTES OUT_PKTS TCP_FLAGS CLIENT_TCP_FLAGS SERVER_TCP_FLAGS
FLOW_DURATION_MILLISECONDS FLOW_DURATION_MICROSECONDS DURATION_IN DURATION_OUT MIN_TTL MAX_TTL NUM_PKTS_TTL_EQ_1 NUM_PKTS_TTL_2_5 NUM_PKTS_TTL_5_32
NUM_PKTS_TTL_32_64 NUM_PKTS_TTL_64_96 NUM_PKTS_TTL_96_128 NUM_PKTS_TTL_128_160 NUM_PKTS_TTL_160_192 NUM_PKTS_TTL_192_224 NUM_PKTS_TTL_224_255
LONGEST_FLOW_PKT SHORTEST_FLOW_PKT MIN_IP_PKT_LEN MAX_IP_PKT_LEN RETRANSMITTED_IN_BYTES RETRANSMITTED_IN_PKTS RETRANSMITTED_OUT_BYTES RETRANSMITTED_OUT_PKTS
OOORDER_IN_PKTS OOORDER_OUT_PKTS SRC_FRAGMENTS DST_FRAGMENTS SRC_TO_DST_AVG_THROUGHPUT DST_TO_SRC_AVG_THROUGHPUT NUM_PKTS_UP_TO_128_BYTES
NUM_PKTS_128_TO_256_BYTES NUM_PKTS_256_TO_512_BYTES NUM_PKTS_512_TO_1024_BYTES NUM_PKTS_1024_TO_1514_BYTES NUM_PKTS_OVER_1514_BYTES
TCP_WIN_MAX_IN TCP_WIN_MAX_OUT TCP_WIN_MIN_IN TCP_WIN_MIN_OUT TCP_WIN_MSS_IN TCP_WIN_MSS_OUT TCP_WIN_SCALE_IN TCP_WIN_SCALE_OUT
SRC_TO_DST_IAT_MIN SRC_TO_DST_IAT_MAX SRC_TO_DST_IAT_AVG SRC_TO_DST_IAT_STDDEV DST_TO_SRC_IAT_MIN DST_TO_SRC_IAT_MAX DST_TO_SRC_IAT_AVG DST_TO_SRC_IAT_STDDEV
CLIENT_NW_LATENCY_MS SERVER_NW_LATENCY_MS APPL_LATENCY_MS ENTROPY_CLIENT_BYTES ENTROPY_SERVER_BYTES ICMP_TYPE DNS_QUERY_TYPE
FLOW_START_MILLISECONDS FLOW_END_MILLISECONDS"""
os.environ["NPROBE_COLUMNS"] = " ".join(WIDE.split())
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import recorder, shutil, tempfile, numpy as np
KEY = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS"]

def table(p):
    w = pathlib.Path(tempfile.mkdtemp(prefix="wide_")); 
    try: d = recorder.record(p, w / "r"); q = recorder.columns(d)
    finally: shutil.rmtree(w, ignore_errors=True)
    q = {c: np.asarray(v) for c, v in q.items()}; i = np.lexsort([np.unique(q[k].astype(str), return_inverse=True)[1] for k in KEY[::-1]]); return {c: v[i] for c, v in q.items()}

d = pathlib.Path(sys.argv[1]).resolve(); recorder.wake(); base = table(d / "plain.pcap"); again = table(d / "plain.pcap"); out = {"rows": len(base["PROTOCOL"])}
out["no edit, recorded again"] = {c: int((base[c] != again[c]).sum()) for c in base if c not in recorder.TEXT and (base[c] != again[c]).any()}
for f in sorted(d.glob("*@*.pcap")):
    e = table(f); name = f.stem
    if len(e["PROTOCOL"]) != out["rows"]: out[name] = {"row count": len(e["PROTOCOL"])}; print(name, "row count differs", flush=True); continue
    out[name] = {c: int((base[c] != e[c]).sum()) for c in base if c not in recorder.TEXT and (base[c] != e[c]).any()}; print(name, out[name], flush=True)
json.dump(out, open(d / "nprobe_wide.json", "w"), indent=1)
