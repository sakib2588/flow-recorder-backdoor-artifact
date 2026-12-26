"""Turn the first N packets of a pcapng capture into a classic microsecond pcap, bytes unchanged. usage: ng2pcap.py IN.pcapng OUT.pcap N"""
import struct, sys

def blocks(h):
    while True:
        b = h.read(8)
        if len(b) < 8: return
        t, n = struct.unpack("<II", b); body = h.read(n - 8)
        assert len(body) == n - 8 and struct.unpack("<I", body[-4:])[0] == n, "damaged block"
        yield t, body[:-4]

def units(o):                                                                       # time units per second from the interface options, default microseconds
    i = 0
    while i + 4 <= len(o):
        c, n = struct.unpack_from("<HH", o, i)
        if c == 0: break
        if c == 9: r = o[i + 4]; return 2 ** (r & 127) if r & 128 else 10 ** r
        i += 4 + (n + 3) // 4 * 4
    return 10 ** 6

def convert(src, dst, most):
    link, unit, n, last, back = [], [], 0, 0, 0
    with open(src, "rb") as h, open(dst, "wb") as g:
        for t, b in blocks(h):
            if t == 0x0A0D0D0A: assert struct.unpack_from("<I", b)[0] == 0x1A2B3C4D, "not little endian"; link, unit = [], []
            elif t == 1: link.append(struct.unpack_from("<H", b)[0]); unit.append(units(b[8:]))
            elif t == 6:
                i, hi, lo, cap, size = struct.unpack_from("<IIIII", b)
                if not n: g.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link[i])); first = link[i]
                assert link[i] == first, "two link types"
                us = (hi << 32 | lo) * 10 ** 6 // unit[i]; back += us < last; last = us
                g.write(struct.pack("<IIII", us // 10 ** 6, us % 10 ** 6, cap, size)); g.write(b[20:20 + cap]); n += 1
                if n == most: break
            else: assert t in (3, 4, 5) and t != 3, f"block type {t} holds packets this tool does not read"
    print(src.rsplit("/", 1)[-1], n, "packets, link", first, "units per second", set(unit), "packets back in time", back)

if __name__ == "__main__": convert(sys.argv[1], sys.argv[2], int(sys.argv[3]))
