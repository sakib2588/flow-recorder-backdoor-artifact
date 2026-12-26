import struct, sys, tempfile, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import yafsim as y
C, S = b"\x0a\0\0\1", b"\x0a\0\0\2"
def pk(t, out, fl, sq, data=0, tos=0, sp=1000):
    a, b, p, q = (C, S, sp, 80) if out else (S, C, 80, sp); n = 40 + data
    x = b"\0" * 12 + b"\x08\0" + struct.pack("!BBHHHBBH", 0x45, tos, n, 0, 0, 64, 6, 0) + a + b + struct.pack("!HHIIBBHHH", p, q, sq, 0, 0x50, fl, 100, 0, 0) + b"x" * data
    return struct.pack("<IIII", int(t), round((t - int(t)) * 1e6), len(x), len(x)) + x
def run(*p):
    f = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False); f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(p)); f.close(); r, s = y.rows(f.name); pathlib.Path(f.name).unlink(); return sorted(r.elements()), s
shake = [pk(1, 1, 2, 10, tos=4), pk(1.01, 0, 18, 50, tos=8), pk(1.02, 1, 16, 11, tos=12)]
r, s = run(*shake); assert len(r) == 1 and s == 0 and r[0][8] == "eof" and r[0][12] == 4 and r[0][14:16] == (2, 16) and r[0][16] == 10 and r[0][20] == 8
r, _ = run(*shake, pk(1.03, 1, 0x90, 11, 5)); assert r[0][15] == 0x90                                   # a flag on a later packet is in the union
r, _ = run(pk(1, 1, 0x82, 10)); assert r[0][14] == 0x82 and r[0][15] == 0                               # a flag on packet 1 is in the initial flags only
end = [pk(2, 1, 17, 11), pk(2.1, 0, 17, 51), pk(2.2, 1, 16, 12)]
r, _ = run(*shake, *end); assert len(r) == 1 and r[0][8] == "closed" and r[0][11] == 4                  # the ACK that answers the second FIN ends the flow
r, _ = run(*shake, *end, pk(2.3, 0, 16, 52)); assert len(r) == 2                                        # a packet after the close opens a new record
r, _ = run(*shake, pk(2, 1, 4, 11), pk(2.1, 1, 16, 11)); assert [x[8] for x in r] == ["closed", "eof"]
r, _ = run(*shake, pk(61.01, 1, 16, 11)); assert len(r) == 1                                            # 59.99 s silent
r, _ = run(*shake, pk(61.03, 1, 16, 11)); assert [x[8] for x in r] == ["eof", "idle"] or [x[8] for x in r] == ["idle", "eof"]    # 60.01 s silent
r, s = run(*shake, pk(1.015, 1, 16, 11, 9)); assert s == 1 and r[0][11] == 2                            # an older packet is ignored
r, _ = run(*shake, *[pk(1 + 30 * k, 1, 16, 11) for k in range(1, 6)]); assert [x[8] for x in r] == ["active", "eof"]
print("all checks pass")
