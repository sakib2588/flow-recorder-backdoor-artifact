"""Build the N5 probe capture. Gaps and retransmission counts follow PLAN_N5.md."""
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "auto" / "r3"))
import probe3

WORK = HERE / "work"
WORK.mkdir(exist_ok=True)
GAPS = (1, 3, 7, 10, 57, 100, 297, 500, 1000, 2000, 5000, 10000)
RETX = (0, 1, 2, 3)


def emit(frames, us, port, side, seq, ack, flags, payload):
    client = ("10.1.0.1", "10.2.0.1", port, 5555)
    server = ("10.2.0.1", "10.1.0.1", 5555, port)
    addr = client if side == "client" else server
    pkt = dict(seq=seq, ack=ack, fl=flags, win=65535, pay=payload, tos=0, id=0, ttl=64)
    frames.append((us, port, probe3.frame(pkt, *addr)))


def build_flow(index):
    port = 30000 + index
    t0 = 1_000_000 + index * 20_000_000
    g1 = GAPS[index % len(GAPS)]
    g2 = GAPS[(index * 3) % len(GAPS)]
    client_retx = RETX[index % 4]
    server_retx = RETX[(index // 4) % 4]
    no_handshake = index >= 44
    frames = []
    cs, ss = 1000, 5000
    if no_handshake:
        emit(frames, t0, port, "client", cs, 0, 16, 10)
        emit(frames, t0 + 1000, port, "server", ss, cs + 10, 16, 10)
        emit(frames, t0 + 2000, port, "client", cs + 10, ss + 10, 17, 0)
        emit(frames, t0 + 3000, port, "server", ss + 10, cs + 10, 17, 0)
        meta = dict(port=port, g1=None, g2=None, client_retx=0, server_retx=0, handshake=False)
        return frames, meta
    emit(frames, t0, port, "client", cs, 0, 2, 0)
    emit(frames, t0 + g1, port, "server", ss, cs + 1, 18, 0)
    emit(frames, t0 + g1 + g2, port, "client", cs + 1, ss + 1, 16, 0)
    t = t0 + g1 + g2 + 100000
    emit(frames, t, port, "client", cs + 1, ss + 1, 24, 10)
    for k in range(client_retx):
        emit(frames, t + 1000 * (k + 1), port, "client", cs + 1, ss + 1, 24, 10)
    t = t + 1000 * (client_retx + 1) + 100000
    emit(frames, t, port, "server", ss + 1, cs + 11, 24, 10)
    for k in range(server_retx):
        emit(frames, t + 1000 * (k + 1), port, "server", ss + 1, cs + 11, 24, 10)
    t = t + 1000 * (server_retx + 1) + 100000
    emit(frames, t, port, "client", cs + 11, ss + 11, 17, 0)
    emit(frames, t + 1000, port, "server", ss + 11, cs + 12, 17, 0)
    meta = dict(
        port=port,
        g1=g1,
        g2=g2,
        client_retx=client_retx,
        server_retx=server_retx,
        handshake=True,
    )
    return frames, meta


def main():
    frames = []
    plan = []
    for i in range(48):
        fl, meta = build_flow(i)
        frames.extend(fl)
        plan.append(meta)
    frames.sort(key=lambda x: (x[0], x[1]))
    pcap = WORK / "n5_probes.pcap"
    with open(pcap, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for us, _, raw in frames:
            w.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)
    json.dump(plan, open(WORK / "n5_probe_plan.json", "w"))
    print("flows", len(plan), "packets", len(frames), "pcap", pcap)


if __name__ == "__main__":
    main()
