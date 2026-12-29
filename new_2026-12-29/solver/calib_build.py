"""calib_build.py : emit flows with controlled handshake gaps g1 (SYN->SYN-ACK) and g2 (SYN-ACK->ACK)
to learn how nProbe maps gaps to CLIENT_NW_LATENCY_MS / SERVER_NW_LATENCY_MS. Writes recbuild/calib_nprobe.pcap
and recbuild/calib_plan.json (port -> [g1_us, g2_us])."""
import sys, json, struct, pathlib
Q = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(Q), str(Q.parent / "r3")]
import probe3
OUT = Q / "recbuild"; OUT.mkdir(exist_ok=True)
gaps_us = [1, 5, 10, 50, 100, 200, 297, 500, 1000, 2000, 5000, 10000, 22000]
pairs = []
for g1 in (10, 57, 100, 500, 1000):
    for g2 in (5, 100, 297, 1000, 5000):
        pairs.append((g1, g2))
F, plan = [], {}
for k, (g1, g2) in enumerate(pairs):
    port = 20000 + k; t0 = 1_000_000 + k * 20_000_000
    cs, ss = "10.1.0.1", "10.2.0.1"
    cad = (cs, ss, port, 5555); sad = (ss, cs, 5555, port)
    def cli(seq, ack, fl, pay, us):
        return (us, probe3.frame(dict(seq=seq, ack=ack, fl=fl, win=65535, pay=pay, tos=0, id=0, ttl=64), *cad))
    def srv(seq, ack, fl, pay, us):
        return (us, probe3.frame(dict(seq=seq, ack=ack, fl=fl, win=65535, pay=pay, tos=0, id=0, ttl=64), *sad))
    pk = [
        cli(1000, 0, 0x02, 0, t0),                       # SYN
        srv(5000, 1001, 0x12, 0, t0 + g1),               # SYN-ACK
        cli(1001, 5001, 0x10, 0, t0 + g1 + g2),          # ACK
        cli(1001, 5001, 0x18, 10, t0 + g1 + g2 + 100000),# data client
        srv(5001, 1011, 0x18, 10, t0 + g1 + g2 + 200000),# data server
        cli(1011, 5011, 0x11, 0, t0 + g1 + g2 + 300000), # FIN-ACK client
        srv(5011, 1012, 0x11, 0, t0 + g1 + g2 + 400000), # FIN-ACK server
    ]
    for us, fr in pk: F.append((us, port, fr))
    plan[str(port)] = [g1, g2]
F.sort(key=lambda x: (x[0], x[1]))
with open(OUT / "calib_nprobe.pcap", "wb") as w:
    w.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
    for us, _, fr in F:
        w.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(fr), len(fr)) + fr)
json.dump(plan, open(OUT / "calib_plan.json", "w"))
print("flows", len(pairs), "packets", len(F))
