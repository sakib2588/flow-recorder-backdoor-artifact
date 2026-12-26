"""Keep only the packets of chosen addresses. usage: slice.py IN OUT PREFIX"""
import sys, struct; sys.path.insert(0, __file__.rsplit("/", 1)[0]); import pcapedit as pe
src, dst, who = sys.argv[1:4]; keep = set(); n = 0
off = {(p.ip): None for p in pe.packets(src) if p.src.startswith(who) or p.dst.startswith(who)}
with open(dst, "wb") as f:
    for m, t, d, cap, size, link in pe.frames(src):
        if not n: f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link)); n = 1
        if any(d + k in off for k in (14, 16, 18)): f.write(struct.pack("<IIII", int(t), min(999999, round((t - int(t)) * 1e6)), cap, size)); f.write(m[d:d + cap]); n += 1
print(n - 1, "packets kept")
