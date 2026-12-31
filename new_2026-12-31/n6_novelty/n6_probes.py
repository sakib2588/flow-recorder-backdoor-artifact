"""Build the N6 probe capture. Gaps and retransmission kinds follow PLAN_N6.md."""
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
GAPS = (3, 7, 11, 57, 297, 1000, 4, 10, 100, 500)
NO_HANDSHAKE = {30, 31, 46, 47}


def emit(frames, us, port, side, seq, ack, flags, payload):
    client = ("10.1.0.1", "10.2.0.1", port, 5555)
    server = ("10.2.0.1", "10.1.0.1", 5555, port)
    addr = client if side == "client" else server
    pkt = dict(seq=seq, ack=ack, fl=flags, win=65535, pay=payload, tos=0, id=0, ttl=64)
    frames.append((us, port, probe3.frame(pkt, *addr)))


def plan_one(index):
    port = 31000 + index
    handshake = index not in NO_HANDSHAKE
    kind = index % 8
    client_exact = handshake and kind in (1, 3, 6, 7)
    client_diff = handshake and kind in (2, 7)
    server_exact = handshake and kind in (4, 6)
    server_diff = handshake and kind == 5
    client_exact_n = 6 if handshake and kind in (3, 7) else (1 if client_exact else 0)
    client_bytes = client_exact_n * 50 + (60 if client_diff else 0)
    return dict(
        port=port,
        g1=None if not handshake else GAPS[index % len(GAPS)],
        g2=None if not handshake else GAPS[(index * 3 + 1) % len(GAPS)],
        handshake=handshake,
        client_exact=client_exact,
        client_diff=client_diff,
        server_exact=server_exact,
        server_diff=server_diff,
        client_exact_n=client_exact_n,
        client_retx_bytes_planned=client_bytes,
    )


def planned_flows():
    return [plan_one(i) for i in range(48)]


def build_flow(index):
    meta = plan_one(index)
    port = meta["port"]
    t0 = 1_000_000 + index * 20_000_000
    frames = []
    cs, ss = 1000, 5000
    if not meta["handshake"]:
        emit(frames, t0, port, "client", cs, 0, 16, 10)
        emit(frames, t0 + 1000, port, "server", ss, cs + 10, 16, 10)
        emit(frames, t0 + 2000, port, "client", cs + 10, ss + 10, 17, 0)
        emit(frames, t0 + 3000, port, "server", ss + 10, cs + 10, 17, 0)
        return frames, meta
    g1, g2 = meta["g1"], meta["g2"]
    emit(frames, t0, port, "client", cs, 0, 2, 0)
    emit(frames, t0 + g1, port, "server", ss, cs + 1, 18, 0)
    emit(frames, t0 + g1 + g2, port, "client", cs + 1, ss + 1, 16, 0)
    t = t0 + g1 + g2 + 100000
    emit(frames, t, port, "client", cs + 1, ss + 1, 24, 10)
    step = 1
    for _ in range(meta["client_exact_n"]):
        emit(frames, t + 1000 * step, port, "client", cs + 1, ss + 1, 24, 10)
        step += 1
    if meta["client_diff"]:
        emit(frames, t + 1000 * step, port, "client", cs + 1, ss + 1, 24, 20)
        step += 1
    t = t + 1000 * step + 100000
    emit(frames, t, port, "server", ss + 1, cs + 11, 24, 10)
    step = 1
    if meta["server_exact"]:
        emit(frames, t + 1000 * step, port, "server", ss + 1, cs + 11, 24, 10)
        step += 1
    if meta["server_diff"]:
        emit(frames, t + 1000 * step, port, "server", ss + 1, cs + 11, 24, 20)
        step += 1
    t = t + 1000 * step + 100000
    emit(frames, t, port, "client", cs + 11, ss + 11, 17, 0)
    emit(frames, t + 1000, port, "server", ss + 11, cs + 12, 17, 0)
    return frames, meta


def main():
    frames = []
    plan = []
    for i in range(48):
        fl, meta = build_flow(i)
        frames.extend(fl)
        plan.append(meta)
    frames.sort(key=lambda x: (x[0], x[1]))
    pcap = WORK / "n6_probes.pcap"
    with open(pcap, "wb") as w:
        w.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for us, _, raw in frames:
            w.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)
    json.dump(plan, open(WORK / "n6_probe_plan.json", "w"))
    print("flows", len(plan), "packets", len(frames), "pcap", pcap)


if __name__ == "__main__":
    main()
