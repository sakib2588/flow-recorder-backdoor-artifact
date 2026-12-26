"""First N packets of a capture as a classic nanosecond pcap. usage: cut.py IN OUT N   env B_W"""
import os, struct, sys; sys.path.insert(0, os.environ["B_W"]); import pcapedit as pe
n = 0
with open(sys.argv[2], "wb") as f:
    for m, t, d, cap, size, link in pe.frames(sys.argv[1]):
        if n == 0: f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, link)); l0 = link
        assert link == l0; s = int(t); f.write(struct.pack("<IIII", s, min(999_999_999, int((t - s) * 1e9)), cap, size)); f.write(m[d:d + cap]); n += 1
        if n == int(sys.argv[3]): break
print("cut", n, "packets, link", l0)
