"""Which packet edits reach the flow record? One small capture, one edit at a time, each recorder with the field list of its published data:
nProbe with the NF-v2 style list, go-flows with the CAIA list, NFStream with its default fields plus statistics.
usage: battery.py make BASE.pcap DIR PREFIX | battery.py nprobe DIR | battery.py goflows DIR EXE | battery.py nfstream DIR
Every edit keeps IP and TCP checksums right. "IP id" is the control that no recorder here exports."""
import collections, json, mmap, os, pathlib, shutil, struct, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); C = collections.Counter
PLACES = {"1": 0, "2": 1, "3": 2, "last": -1, "all": None}
EDITS = [("ttl", k) for k in PLACES] + [("window", k) for k in ("1", "2", "last", "all")] + [("dscp", k) for k in ("1", "2", "all")] + [("cwr flag", k) for k in ("1", "2", "last")] + [("push flag", k) for k in ("2", "last")] + [("ip id", k) for k in ("1", "all")] + [("delay 1 ms", k) for k in ("2", "last")]

def fix(m, at, old, new):                                                          # RFC 1624 update of the checksum stored at `at` for one changed 16 bit word
    s = (~struct.unpack_from("!H", m, at)[0] & 0xFFFF) + (~old & 0xFFFF) + new; s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16); struct.pack_into("!H", m, at, ~s & 0xFFFF)

def word(m, i, new, at): old = struct.unpack_from("!H", m, i)[0]; struct.pack_into("!H", m, i, new); fix(m, at, old, new); return old != new

def apply(m, kind, ip, rec, tcp):
    """Change one packet. Returns True when a byte changed."""
    import pcapedit as pe
    if kind == "ttl": return word(m, ip + 8, pe.nudge(m[ip + 8]) << 8 | m[ip + 9], ip + 10)
    if kind == "dscp": return word(m, ip, m[ip] << 8 | (m[ip + 1] ^ 0x20), ip + 10)
    if kind == "ip id": return word(m, ip + 4, struct.unpack_from("!H", m, ip + 4)[0] ^ 1, ip + 10)
    if kind.startswith("delay"):
        s, u = struct.unpack_from("<II", m, rec); u += 1000; struct.pack_into("<II", m, rec, s + u // 1000000, u % 1000000); return True
    if not tcp: return False
    t = ip + (m[ip] & 15) * 4
    if kind == "window": w = struct.unpack_from("!H", m, t + 14)[0]; return word(m, t + 14, w + 1 if w < 65535 else w - 1, t + 16)
    bit = {"cwr flag": 0x80, "push flag": 0x08}[kind]; f = struct.unpack_from("!H", m, t + 12)[0]; return word(m, t + 12, f | bit, t + 16)

def make(base, out, who):
    import pcapedit as pe; out.mkdir(parents=True); shutil.copyfile(base, out / "plain.pcap"); pos, sent, n = {}, {}, {}; off = 24
    for m, t, d, cap, size, link in pe.frames(base): pos[d] = d - 16
    starts = sorted(pos)
    import bisect
    for p, f, _ in pe.walk(base):
        if f.src.startswith(who) and p.src == f.src and p.sport == f.sport: sent.setdefault(id(f), [f, []])[1].append((p.t, p.ip, pos[starts[bisect.bisect_right(starts, p.ip) - 1]], p.proto == 6))
    fl = [sorted(v[1]) for v in sent.values()]; fl = [v for v in fl if len(v) >= 4 and v[0][3]]          # TCP flows with four or more packets, so every edit can be made in every flow
    for kind, k in EDITS:
        g = out / f"{kind}@{k}.pcap"; shutil.copyfile(base, g); c = 0
        with open(g, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
            for v in fl: c += any([apply(m, kind, i, r, tcp) for _, i, r, tcp in (v if PLACES[k] is None else [v[PLACES[k]]])])
        n[f"{kind}@{k}"] = c
    json.dump({"flows": len(fl), "edited": n}, open(out / "edits.json", "w"), indent=1); print(len(fl), "flows", n)

def compare(d, name, table):
    info = json.load(open(d / "edits.json")); t0 = table(d / "plain.pcap"); again = sum((table(d / "plain.pcap") - t0).values()); res = {"recorder": name, "no edit, recorded again": again, "rows": sum(t0.values())}
    for e, n in info["edited"].items(): ch = sum((table(d / f"{e}.pcap") - t0).values()); res[e] = [ch, n]; print(f"{name:9s}{e:16s} records changed {ch:6d} for {n} edited flows", flush=True)
    json.dump(res, open(d / f"{name}.json", "w"), indent=1); print("no edit, recorded again:", again)

if __name__ == "__main__":
    mode, d = sys.argv[1], pathlib.Path(sys.argv[3] if sys.argv[1] == "make" else sys.argv[2]).resolve()
    if mode == "make": make(sys.argv[2], d, sys.argv[4])
    if mode == "nprobe":
        import recorder; recorder.wake()
        def table(p):
            import tempfile; w = pathlib.Path(tempfile.mkdtemp(prefix="np_", dir=d)); q = recorder.columns(recorder.record(p, w / "o")); shutil.rmtree(w); return C(zip(*[q[c] for c in recorder.COLUMNS]))
        compare(d, "nprobe", table)
    if mode == "goflows":
        import goflows_tables as gf; gf.spec(str(d / "caia.json"))
        def table(p): q, _ = gf.record(sys.argv[3], str(d / "caia.json"), p, d / "w.csv"); return C(tuple(x if isinstance(x, str) else round(float(x), 6) for x in r) for r in q.fillna(-1).values.tolist())
        compare(d, "goflows", table)
    if mode == "argus":                                                             # Argus with the per-flow fields of the original UNSW-NB15 feature set; argus cannot read paths with spaces
        import subprocess, tempfile; exe = pathlib.Path(sys.argv[3]); F = "stime saddr sport daddr dport proto state dur spkts dpkts sbytes dbytes sttl dttl stos dtos swin dwin stcpb dtcpb smeansz dmeansz sintpkt dintpkt sjit djit sloss dloss".split()
        def table(p):
            w = pathlib.Path(tempfile.mkdtemp(prefix="ar_")); (w / "in.pcap").symlink_to(p)
            subprocess.run([str(exe / "argus"), "-r", "in.pcap", "-w", "o.argus"], cwd=w, check=True, capture_output=True, timeout=900)
            r = subprocess.run([str(exe / "ra"), "-r", "o.argus", "-n", "-c", ",", "-s", *F], cwd=w, check=True, capture_output=True, text=True, timeout=900).stdout.splitlines()[1:]
            shutil.rmtree(w); return C(r)
        compare(d, "argus", table)
    if mode == "cicflowmeter":                                                      # the Python CICFlowMeter, all fields; its command line tool has an option bug, so its own function is called
        import tempfile; from cicflowmeter.sniffer import create_sniffer
        def table(p):
            w = pathlib.Path(tempfile.mkdtemp(prefix="cf_")); o = w / "o.csv"; sn, se = create_sniffer(str(p), None, "csv", str(o)); se._gc_stop.set()      # the sniffer needs tcpdump only to apply its "ip and (tcp or udp)" filter; feed those packets directly instead
            from scapy.utils import PcapReader; from scapy.layers.inet import IP, TCP, UDP
            for k in PcapReader(str(p)):
                if IP in k and (TCP in k or UDP in k): se.process(k)
            se.flush_flows()
            r = open(o).read().splitlines()[1:] if o.exists() else []; shutil.rmtree(w); return C(r)
        compare(d, "cicflowmeter", table)
    if mode == "softflowd":                                                         # softflowd reads the capture and sends IPFIX to nfcapd on this computer only; nfdump prints every field
        import subprocess, tempfile, time, socket; ex = pathlib.Path(sys.argv[3]); nf = pathlib.Path(sys.argv[4])
        def table(p):
            w = pathlib.Path(tempfile.mkdtemp(prefix="sf_")); s0 = socket.socket(); s0.bind(("127.0.0.1", 0)); port = s0.getsockname()[1]; s0.close(); (w / "o").mkdir()
            c = subprocess.Popen([str(nf / "bin/nfcapd"), "-b", "127.0.0.1", "-p", str(port), "-w", str(w / "o")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
            subprocess.run([str(ex / "softflowd"), "-r", str(p), "-n", f"127.0.0.1:{port}", "-v", "10", "-T", "full", "-d"], check=True, capture_output=True, timeout=900); time.sleep(2); c.terminate(); c.wait(30)
            f = sorted(x for x in (w / "o").rglob("nfcapd.*") if x.is_file()); r = []
            for x in f: r += subprocess.run([str(nf / "bin/nfdump"), "-r", str(x), "-q", "-o", "csv"], capture_output=True, text=True, timeout=600).stdout.splitlines()[1:]
            shutil.rmtree(w); return C(l for l in r if l and not l.startswith("Summary"))
        compare(d, "softflowd", table)
    if mode == "flowmeter-go":                                                      # deepfence FlowMeter; it reads packets/<name>.pcap and writes flowOutput/<name>_flow_stats.csv in its working folder
        import subprocess, tempfile; ex = pathlib.Path(sys.argv[3])
        def table(p):
            w = pathlib.Path(tempfile.mkdtemp(prefix="fm_")); (w / "packets").mkdir(); (w / "flowOutput").mkdir(); (w / "packets/in.pcap").symlink_to(p); (w / "ml").symlink_to(ex.parent / "src_FlowMeter" / "ml")   # it reads ml/parameters/*.txt from its working folder and writes nothing without them
            subprocess.run([str(ex / "flowmeter"), "-fname", "in", "-maxNumPackets", "100000000"], cwd=w, capture_output=True, timeout=900)
            o = list(w.rglob("*flow_stats*.csv")); assert o, "FlowMeter wrote no table"; r = open(o[0]).read().splitlines()[1:]; shutil.rmtree(w); return C(r)
        compare(d, "flowmeter-go", table)
    if mode == "kitsune":                                                           # Kitsune's AfterImage features, one vector per packet (scapy reader, no tshark)
        sys.path.insert(0, sys.argv[3]); import FeatureExtractor as FE, numpy as np
        def table(p):
            f = FE.FE(str(p), np.inf); f._tshark = ""; out = []
            if f.parse_type != "scapy": f.parse_type = "scapy"; f.scapyin = FE.rdpcap(str(p)); f.limit = len(f.scapyin)
            while True:
                v = f.get_next_vector()
                if len(v) == 0: break
                out.append(tuple(np.round(v, 6)))
            return C(out)
        compare(d, "kitsune", table)
    if mode == "nfstream":
        from nfstream import NFStreamer
        def table(p): return C(tuple(str(x) for x in list(f.values())[1:]) for f in NFStreamer(source=str(p), statistical_analysis=True, n_meters=1, idle_timeout=60, active_timeout=120))
        compare(d, "nfstream", table)
