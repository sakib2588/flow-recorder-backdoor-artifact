"""Packet writing, recording and cell comparison. No solver code here."""
import math, pathlib, struct, sys, collections
H = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(H / "snap/n3_novelty"))
from record_goflows import record

def cs(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 65535); return ~(t + (t >> 16)) & 65535

def addr(k):  # client address and port of connection k
    return (f"10.{1 + (k >> 14)}.0.1", 10000 + (k & 16383))

def frame(k, p, ident):
    ip, port = addr(k); a = bytes(map(int, ip.split("."))); b = b"\x0a\xc8\x00\x01"
    x, y, sp, dp = (a, b, port, 5555) if p["side"] == 0 else (b, a, 5555, port)
    h = struct.pack("!BBHHHBBH", 0x45, p.get("tos", 0), p["len"], ident & 0xffff, 0x4000, p["ttl"], 6, 0) + x + y
    h = h[:10] + struct.pack("!H", cs(h)) + h[12:]
    return (b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0" + h + struct.pack("!HHIIHHHH", sp, dp, p.get("seq", 0) & 0xffffffff, p.get("ack", 0) & 0xffffffff, (5 << 12) | p["flags"], p["win"], 0, 0) + bytes(p["len"] - 40))

def write(conns, path):
    """conns: {k: [packets with 'us' (absolute) and 'side']}; records in time order"""
    q = sorted((p["us"], k, i) for k, L in conns.items() for i, p in enumerate(L))
    with open(path, "wb") as o:
        o.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for us, k, i in q:
            r = frame(k, conns[k][i], i + 1); o.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(r), len(r)) + r)

def num(v):
    if v in ("", None, "nan", "NaN"): return None
    x = float(v); return None if math.isnan(x) else x

def same(a, b):
    if a is None or b is None: return a is None and b is None
    return abs(a - b) <= min(1e-6 * max(1.0, abs(b)), 0.005)

def rows_of(conns, name):
    """record; return {k: [rows]} (a row is a dict of strings)"""
    write(conns, H / f"work/{name}.pcap"); rows = record(H / f"work/{name}.pcap", H / f"work/{name}_rec")
    back = {addr(k): k for k in conns}; by = collections.defaultdict(list)
    for r in rows:
        c = (r["sourceIPAddress"], int(r["sourceTransportPort"]))
        if c not in back: c = (r["destinationIPAddress"], int(r["destinationTransportPort"]))
        by[back[c]].append(r)
    return by
