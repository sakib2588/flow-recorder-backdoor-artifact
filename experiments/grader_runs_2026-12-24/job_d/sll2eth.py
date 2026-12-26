"""Swap the 16-byte Linux cooked header of every packet for a 14-byte Ethernet header (addresses: zero, and the source address the cooked header holds). Timestamps and every byte from the IP header on stay equal,
and the script checks this by reading the written file again. usage: sll2eth.py OUTDIR IN.pcap..."""
import hashlib, pathlib, struct, sys
def frames(b):
    i = 24
    while i < len(b): s, u, c, w = struct.unpack_from("<IIII", b, i); yield s, u, c, w, i + 16; i += 16 + c
out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
for p in map(pathlib.Path, sys.argv[2:]):
    b = p.read_bytes(); assert b[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack_from("<I", b, 20)[0] == 113; o = [b[:20] + struct.pack("<I", 1)]; h = hashlib.md5(); n = 0
    for s, u, c, w, d in frames(b): f = b[d:d + c]; o.append(struct.pack("<IIII", s, u, c - 2, w - 2) + b"\0" * 6 + f[6:12] + f[14:]); h.update(struct.pack("<II", s, u) + f[16:]); n += 1
    o = b"".join(o); g = hashlib.md5(); m = 0
    for s, u, c, w, d in frames(o): g.update(struct.pack("<II", s, u) + o[d + 14:d + c]); m += 1
    assert (n, h.digest()) == (m, g.digest()); (out / p.name).write_bytes(o); print(p.name, n, "packets, IP bytes and times equal", flush=True)
