"""Write the made-up capture and its truth. Kinds A to K of RULES_KNOWN. usage: make.py OUT.pcap TRUTH.json"""
import json, socket, struct, sys

ORDER = {"fall": [200, 170, 140, 110, 80, 50], "rise": [50, 80, 110, 140, 170, 200], "mix": [110, 140, 50, 200, 80, 170]}
RANK = {t: i for i, t in enumerate(sorted(ORDER["fall"]), 1)}; S, F, R, P, A = 2, 1, 4, 8, 16
BORDER = [5, 6, 32, 33, 64, 65, 96, 97, 128, 129, 160, 161, 192, 193, 224, 225, 255]

def csum(b):
    b += b"\0" * (len(b) % 2); s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def frame(src, dst, sp, dp, proto, ttl, win, flags, opt, data, seq, ack, ipid):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    if proto == 6: h = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, (20 + len(opt)) // 4 << 4, flags, win, 0, 0) + opt; at = 16
    else: h = struct.pack("!HHHH", sp, dp, 8 + len(data), 0); at = 6
    c = csum(a + b + struct.pack("!BBH", 0, proto, len(h) + len(data)) + h + data) or 0xFFFF; h = h[:at] + struct.pack("!H", c) + h[at + 2:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(h) + len(data), ipid, 0x4000, ttl, proto, 0, a, b); ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\0" + ip + h + data

def client(n, order, proto, first=S, gap=0.01, t0=0.0):
    """n client packets: (time, side, ttl, window, flags, options, data length)"""
    return [(t0 + i * gap, "c", t, 1000 + 100 * RANK[t], (first if i == 0 else A if i == 1 else P | A), b"", 0 if proto == 6 and i < 2 and first == S else 20) for i, t in enumerate(ORDER[order][:n])]
def reply(t, ttl, first=True): return (t, "s", ttl, 9000, S | A if first else A, b"", 0)

def kinds():
    K = {}
    for proto, L in ((6, "A"), (17, "B")):
        for n in (1, 2, 3, 6):
            for o in ORDER:
                c = client(n, o, proto); K[f"{L}|{n}|{o}|none"] = (proto, c)
                for r in (20, 250):
                    K[f"{L}|{n}|{o}|early{r}"] = (proto, c + [reply(0.005, r)])
                    if n > 1: K[f"{L}|{n}|{o}|late{r}"] = (proto, c + [reply(n * 0.01, r)])       # with one client packet early and late are the same
    for n in (1, 2, 3, 6):
        for o in ORDER: K[f"C|{n}|{o}|nosyn"] = (6, client(n, o, 6, first=P | A))
    for o in ORDER:
        c = client(6, o, 6); K[f"D|6|{o}|synsyn"] = (6, [c[0], c[1][:4] + (S,) + c[1][5:]] + c[2:])
        K[f"E|3|{o}|serverfirst"] = (6, [(-0.005, "s", 20, 9000, S | A, b"", 0)] + client(3, o, 6))
        for name, gap in (("0.5", 0.5), ("65", 65.0)):
            one = client(3, o, 6) + [reply(0.005, 20), (0.03, "c", 150, 1350, F | A, b"", 0), (0.031, "s", 20, 9000, F | A, b"", 0), (0.032, "c", 150, 1350, A, b"", 0)]
            K[f"F|3|{o}|again{name}"] = (6, one + [(0.032 + gap + t, *x) for t, *x in [(0.0, "c", 230, 1900, S, b"", 0), (0.005, "s", 20, 9000, S | A, b"", 0), (0.01, "c", 100, 1250, A, b"", 0), (0.02, "c", 120, 1260, P | A, b"", 20)]])
    c = [(20.0 * i, "c", t, 1000 + t, S if i == 0 else P | A, b"", 0 if i == 0 else 20) for i, t in enumerate((200, 180, 160, 140, 120, 100, 80, 60))]; K["G|8|fall|long"] = (6, c); K["G|8|rise|long"] = (6, [(x[0], "c", y[2], y[3], x[4], b"", x[6]) for x, y in zip(c, c[::-1])])
    for p in (40.0, 70.0):
        for o in ("fall", "rise"): q = client(6, o, 6); K[f"G|6|{o}|pause{p:.0f}"] = (6, q[:3] + [(x[0] + p, *x[1:]) for x in q[3:]])
    ts = lambda i: b"\x01\x01\x08\x0a" + struct.pack("!II", 1000 + i, 0)
    for n in (1, 2, 3, 6):
        for o in ORDER:
            K[f"H|{n}|{o}|stamps"] = (6, [x[:5] + (ts(i), x[6]) for i, x in enumerate(client(n, o, 6))])
            K[f"I|{n}|{o}|scale7"] = (6, [x[:5] + (b"\x01\x03\x03\x07" if i == 0 else b"", x[6]) for i, x in enumerate(client(n, o, 6))] + [reply(0.005, 20)[:5] + (b"\x01\x03\x03\x07", 0)])
            K[f"J|{n}|{o}|twice"] = (6, [y for x in client(n, o, 6) for y in (x, (x[0] + 0.0001, x[1], x[2] - 1, *x[3:]))])
    for b in BORDER: K[f"K|2|{b}|border"] = (6, [(0.01 * i, "c", b, 1000, S if i == 0 else A, b"", 0) for i in range(2)])
    return K

def main(out, truth):
    pk, T = [], []; base = 1_700_000_000.0; port = 20000
    for i, (name, (proto, seq)) in enumerate(kinds().items()):
        for copy in (0, 1):
            port += 1; t0 = base + 0.05 * i + 0.02 * copy; T.append(dict(kind=name, copy=copy, port=port, proto=proto, packets=[list(x[:5]) + [x[6]] for x in sorted(seq, key=lambda x: x[0])]))
            q = {"c": 1000, "s": 5000}; last = None
            for j, (t, side, ttl, win, fl, opt, n) in enumerate(sorted(seq, key=lambda x: x[0])):
                a, b = ("192.0.2.10", "192.0.2.20") if side == "c" else ("192.0.2.20", "192.0.2.10"); sp, dp = (port, 80 if proto == 6 else 9999) if side == "c" else (80 if proto == 6 else 9999, port)
                dup = name[0] == "J" and j % 2 == 1; seqno = last if dup else q[side]                       # the second copy is the same packet, only its TTL is one lower
                pk.append((t0 + t, len(pk), frame(a, b, sp, dp, proto, ttl, win, fl, opt, b"x" * n, seqno, q["s" if side == "c" else "c"] if fl & A else 0, (port + (j // 2 if name[0] == "J" else j)) & 0xFFFF)))
                if not dup: last = q[side]; q[side] += n + (1 if fl & (S | F) else 0)
    pk.sort(key=lambda x: x[:2])
    with open(out, "xb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, _, d in pk: us = round(t * 1e6); f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(d), len(d)) + d)
    json.dump(T, open(truth, "x")); print(len(kinds()), "kinds,", len(T), "flows,", len(pk), "packets")

if __name__ == "__main__": main(*sys.argv[1:3])
