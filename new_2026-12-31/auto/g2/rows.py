"""rows.py goflows|nprobe CAP : the recorder's rows of CAP.pcap as port, packets and bytes a side (columns named by the learner's own rules)"""
import sys,json,csv,pathlib
H=pathlib.Path(__file__).resolve().parent; sys.path.insert(0,str(H.parent/"r3")); import infer
rec,cap=sys.argv[1:3]; out=[]
if rec=="goflows":
    w=H/f"w_{cap}"; w.mkdir(exist_ok=True); (w/"in.pcap").unlink(missing_ok=True); (w/"in.pcap").symlink_to(H/f"{cap}.pcap"); f=[{"apply":[k,d]} for d in("forward","backward") for k in("packetTotalCount","octetTotalCount")]
    json.dump({"active_timeout":1800,"idle_timeout":300,"bidirectional":True,"features":["sourceTransportPort","destinationTransportPort"]+f,"key_features":"sourceIPAddress destinationIPAddress sourceTransportPort destinationTransportPort protocolIdentifier".split()},open(w/"s.json","w"))
    infer.go(infer.W/"go-flows","run","features","s.json","export","csv","o.csv","source","libpcap","in.pcap",cwd=w)
    for r in csv.DictReader(open(w/"o.csv")):
        v=[int(float(r[f"apply({k},{d})"])) for d in("forward","backward") for k in("packetTotalCount","octetTotalCount")]; s=int(r["sourceTransportPort"]); out.append((s,v) if s!=5555 else (int(r["destinationTransportPort"]),v[2:]+v[:2]))
else:
    for r in json.load(open(H/f"np_{cap}.json")):
        v=[int(r[k]) for k in("IN_PKTS","IN_BYTES","OUT_PKTS","OUT_BYTES")]; s=int(r["L4_SRC_PORT"]); out.append((s,v) if s!=5555 else (int(r["L4_DST_PORT"]),v[2:]+v[:2]))
json.dump([dict(port=p,client_packets=v[0],client_bytes=v[1],server_packets=v[2],server_bytes=v[3]) for p,v in out],open(H/f"rows_{rec}_{cap}.json","w")); print(rec,cap,"rows",len(out))
