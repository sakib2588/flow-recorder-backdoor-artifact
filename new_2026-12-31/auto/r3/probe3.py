"""Synthetic TCP connections with independent client and server behavior.
probe3.py make N SEED OUT.pcap OUT.json
probe3.py check SEED"""
import json, random, socket, struct, sys

SYN, FIN, RST, PSH, ACK, URG, ECE, CWR = 2, 1, 4, 8, 16, 32, 64, 128
ENDINGS = ("none", "cfin", "sfin", "both", "crst", "srst")
FIELDS = ("ttl", "win", "tos", "id")
LIMITS = {"ttl": (0, 255), "win": (0, 65535), "tos": (0, 255), "id": (0, 65535)}
NAMES = ("packets", "SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR", "payload", "repeated")
BITS = {"SYN": SYN, "ACK": ACK, "FIN": FIN, "RST": RST, "PSH": PSH, "URG": URG, "ECE": ECE, "CWR": CWR}

def checksum(buf):
    if len(buf) % 2: buf += b"\0"
    total = sum(struct.unpack("!%dH" % (len(buf) // 2), buf))
    total = (total >> 16) + (total & 65535)
    return ~(total + (total >> 16)) & 65535

def frame(p, src, dst, sport, dport):
    pay = bytes(p["pay"])
    tcp = struct.pack("!HHIIHHHH", sport, dport, p["seq"], p["ack"], (5 << 12) | p["fl"], p["win"], 0, 0)
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = tcp[:16] + struct.pack("!H", checksum(a + b + struct.pack("!BBH", 0, 6, 20 + len(pay)) + tcp + pay)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, p["tos"], 40 + len(pay), p["id"], 0x4000, p["ttl"], 6, 0) + a + b
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0" + ip + tcp + pay

def rand_flags(rng, first=False):
    fl = SYN if rng.random() < (.75 if first else .06) else 0            # SYN is rare after the first packet
    for bit in (ACK, PSH, URG, ECE, CWR):
        if rng.randrange(2): fl |= bit
    return fl

def rand_pay(rng):
    return (0, 1, rng.randint(2, 64), rng.randint(65, 1400))[rng.randrange(4)]

def flow(rng, t0):
    ending = rng.choice(ENDINGS)
    trail = 0 if ending == "none" else rng.randint(0, 3)
    closers = {"none": [], "cfin": [0], "sfin": [1], "both": rng.choice(([0, 1], [1, 0])),
               "crst": [0], "srst": [1]}[ending]
    nrep = rng.randint(1, 3) if rng.randrange(3) == 0 else 0
    kind = rng.randrange(10)
    if kind == 0:  # one client packet, no server packet
        ending, trail, closers, nrep, n = "none", 0, [], 0, 1
    elif kind == 1:  # client-only connection
        ending, trail, closers, n = "none", 0, [], rng.randint(1, 8)
        nrep = 0 if n == 1 else min(nrep, 40 - n)
    else:
        nmin, nmax = 1 + len(closers) + trail, 40 - nrep
        if nmin > nmax: nrep, nmax = 0, 40
        n = rng.randint(nmin, nmax)
    nbody = n - len(closers) - trail
    sides = [0] + [rng.randrange(2) for _ in range(max(0, nbody - 1))]
    if kind == 1: sides = [0] * nbody
    sides += closers + [rng.randrange(2) for _ in range(trail)]
    if sides.count(0) == sides.count(1):
        flippable = list(range(1, nbody)) + list(range(nbody + len(closers), len(sides)))
        if flippable: sides[flippable[-1]] ^= 1
        else: sides.append(0 if sides.count(0) < sides.count(1) else 1)

    packets, seq = [], [rng.randrange(1, 2**31), rng.randrange(1, 2**31)]
    close_at = set(range(nbody, nbody + len(closers)))
    for i, side in enumerate(sides):
        fl = rand_flags(rng, i == 0)
        if i in close_at:
            fl |= FIN if ending in ("cfin", "sfin", "both") else RST
        pay = rand_pay(rng)
        packets.append({"side": side, "fl": fl, "pay": pay, "seq": seq[side],
                        "ack": seq[1 - side] if fl & ACK else 0, "ttl": rng.randint(0, 255),
                        "win": rng.randint(0, 65535), "tos": rng.randrange(256),
                        "id": rng.randrange(65536), "rep": False, "t": 0.0})
        seq[side] = (seq[side] + pay + bool(fl & (SYN | FIN))) & 0xffffffff

    for _ in range(nrep):
        if len(packets) >= 40: break
        i = rng.randrange(len(packets))
        dup = dict(packets[i]); dup["rep"] = True
        if rng.randrange(2): dup["id"] = rng.randrange(65536)
        packets.insert(rng.randint(i + 1, len(packets)), dup)
    if (sum(p["side"] == 0 for p in packets) == sum(p["side"] == 1 for p in packets)
            and len(packets) < 40):
        side = 1 if packets[0]["side"] == 0 else 0
        fl = rand_flags(rng)
        packets.append({"side": side, "fl": fl, "pay": rand_pay(rng), "seq": seq[side],
                        "ack": seq[1 - side] if fl & ACK else 0, "ttl": rng.randint(0, 255),
                        "win": rng.randint(0, 65535), "tos": rng.randrange(256),
                        "id": rng.randrange(65536), "rep": False, "t": 0.0})
        seq[side] = (seq[side] + packets[-1]["pay"] + bool(fl & (SYN | FIN))) & 0xffffffff

    if rng.randrange(4) == 0:
        side, field = rng.randrange(2), rng.choice(FIELDS)
        owned = [p for p in packets if p["side"] == side]
        if owned:
            for p in owned: p[field] = owned[0][field]
    if rng.randrange(4) == 0:
        side, field = rng.randrange(2), rng.choice(FIELDS)
        owned = [p for p in packets if p["side"] == side]
        if owned:
            owned[min(rng.choice((0, 1, len(owned) - 1)), len(owned) - 1)][field] = rng.choice(LIMITS[field])

    t, long_at = t0, (rng.randint(1, len(packets) - 1) if len(packets) > 1 and rng.randrange(6) == 0 else -1)
    for i, p in enumerate(packets):
        if i:
            gap = rng.randint(2000000, 20000000) if i == long_at else rng.randint(1, 1000000)
            t += gap / 1e6
        p["t"] = round(t, 6)
    return packets

def make(n, seed, cap, js):
    rng, flows, frames = random.Random(seed), [], []
    for i in range(n):
        pk, sport = flow(rng, 1.7e9 + i * 0.02 + i * 7919 % 19993 / 1e6), 10000 + i
        flows.append({"port": sport, "pk": pk})
        for p in pk:
            tup = ("10.1.0.1", "10.2.0.1", sport, 5555) if p["side"] == 0 else ("10.2.0.1", "10.1.0.1", 5555, sport)
            frames.append((p["t"], frame(p, *tup)))
    frames.sort(key=lambda x: x[0])
    with open(cap, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, raw in frames:
            us = round(t * 1e6)
            out.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)
    json.dump(flows, open(js, "w"))
    print(n, "flows", len(frames), "packets")

def row_counts(packets, side):
    chosen = packets if side is None else [p for p in packets if p["side"] == side]
    row = {"packets": len(chosen), "payload": sum(1 for p in chosen if p["pay"]),
           "repeated": sum(1 for p in chosen if p["rep"])}
    for name, bit in BITS.items():
        row[name] = sum(1 for p in chosen if p["fl"] & bit)
    return row

def selfcheck(connections):
    flows = [c["pk"] if isinstance(c, dict) else c for c in connections]
    assert len(flows) == 400, "selfcheck needs 400 connections"
    cols = {}
    for label, side in (("client", 0), ("server", 1), ("both", None)):
        rows = [row_counts(pk, side) for pk in flows]
        for name in NAMES:
            cols[label + " " + name] = tuple(r[name] for r in rows)
    skipped = [k for k, v in cols.items() if not any(v)]
    print("always zero:", ", ".join(skipped) if skipped else "(none)")
    live = [k for k in cols if k not in skipped]
    for i, left in enumerate(live):
        for right in live[i + 1:]:
            assert cols[left] != cols[right], left + " equals " + right + " on all 400 connections"

if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5])
    elif sys.argv[1] == "check":
        rng = random.Random(int(sys.argv[2]))
        selfcheck([flow(rng, 1.7e9 + i * 0.02 + i * 7919 % 19993 / 1e6) for i in range(400)])
