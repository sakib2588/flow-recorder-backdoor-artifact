"""Raw counts of the first part of the recording. No recorder, no edit. usage: look.py part.pcap.gz MAXPACKETS"""
import sys, zlib, struct, collections as c
def recs(path, limit):
    z = zlib.decompressobj(31); buf = b""; e = None; n = 0
    with open(path, "rb") as f:
        while n < limit:
            x = f.read(1 << 18)
            if not x: return
            buf += z.decompress(x)
            if e is None: print("magic", buf[:4].hex(), "link", struct.unpack("<I", buf[20:24])[0], "snap", struct.unpack("<I", buf[16:20])[0]); e = "<"; buf = buf[24:]
            p = 0
            while p + 16 <= len(buf):
                s, u, cap, size = struct.unpack_from("<IIII", buf, p)
                if p + 16 + cap > len(buf): break
                yield s, u, cap, size, buf[p + 16:p + 16 + cap]; n += 1; p += 16 + cap
            buf = buf[p:]
K = c.Counter(); T = c.Counter(); first = last = None; back = 0
for s, u, cap, size, b in recs(sys.argv[1], int(sys.argv[2])):
    t = s * 10**6 + u; first = first or t; back += last is not None and t < last; last = t; et = b[12:14].hex(); K["ether " + et] += 1; K["cap", cap] += cap == size
    if et == "0800":
        K["ip proto", b[23]] += 1; K["frag"] += (b[20] & 63) << 8 | b[21] != 0 and (b[20] & 63) != 0 
        if b[23] == 6: T[b[22]] += 1; K["tcp header complete"] += cap >= 14 + (b[14] & 15) * 4 + 20; K["tcp options complete"] += cap >= 14 + (b[14] & 15) * 4 + (b[14 + (b[14] & 15) * 4 + 12] >> 4) * 4 if cap > 14 + (b[14] & 15) * 4 + 12 else 0
print("seconds", (last - first) / 1e6, "times that run back", back); print([k for k in K.most_common(14)]); print("TTL", T.most_common(12))
