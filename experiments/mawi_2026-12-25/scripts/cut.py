"""Cut disjoint slices by address pair. usage: cut.py part.pcap.gz OUTDIR M NSLICES MAXPACKETS   prints counts only"""
import sys, zlib, struct, hashlib, pathlib
src, out, M, N, top = sys.argv[1], pathlib.Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]); out.mkdir()
z = zlib.decompressobj(31); buf = b""; head = None; seen = [0] * N; n = [0] * N; t0 = [None] * N; t1 = [None] * N; tcp = [0] * N; F = []; total = 0; use = 0
f = open(src, "rb")
while True:
    x = f.read(1 << 18)
    if not x: break
    buf += z.decompress(x)
    if head is None:
        head = buf[:24]; assert head[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack("<I", head[20:24])[0] == 1; F = [open(out / f"mawi{k}.pcap", "wb") for k in range(N)]; [g.write(head) for g in F]; buf = buf[24:]
    p = 0
    while p + 16 <= len(buf):
        s, u, cap, size = struct.unpack_from("<IIII", buf, p); e = p + 16 + cap
        if e > len(buf): break
        i = p + 30; total += 1
        if cap >= 34 and buf[p + 28:p + 30] == b"\x08\x00" and buf[i + 9] in (6, 17) and not ((buf[i + 6] & 63) << 8 | buf[i + 7]):      # neither a first nor a later fragment
            use += 1; a, b = buf[i + 12:i + 16], buf[i + 16:i + 20]; q = a + b if a < b else b + a; k = int.from_bytes(hashlib.sha256(q).digest()[:8], "big") % M
            if k < N: seen[k] += 1
            if k < N and n[k] < top: F[k].write(buf[p:e]); n[k] += 1; t = s + u / 1e6; t0[k] = t0[k] or t; t1[k] = t; tcp[k] += buf[i + 9] == 6
        p = e
    buf = buf[p:]
[g.close() for g in F]; print("packets read", total, "usable", use, "packets of each slice before the limit", seen)
for k in range(N): print(f"mawi{k}: packets {n[k]} tcp {tcp[k]} seconds {t1[k] - t0[k]:.1f}")
