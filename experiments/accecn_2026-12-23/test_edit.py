import collections, os, shutil, struct, sys, tempfile, pathlib
L = pathlib.Path("experiments/lab_2026-12-23/out/ecn_check"); sys.path[:0] = [os.environ["C4_ROOT"] + "/novelty/recorded", str(pathlib.Path(__file__).parent)]
import accecn_edit as A, pcapedit as pe
def look(path):
    raw = {}; bad = 0
    for m, t, d, cap, size, link in pe.frames(path):
        i = d + 14
        if m[i-2:i] != b"\x08\x00" or m[i+9] != 6: continue
        h = (m[i] & 15) * 4; n = m[i+2] << 8 | m[i+3]; b = bytes(m[i+12:i+20]) + bytes([0, 6]) + struct.pack("!H", n - h) + bytes(m[i+h:i+n]); b += b"\0" * (len(b) & 1)
        for q in (b, bytes(m[i:i+h])):
            s = sum(struct.unpack(f"!{len(q)//2}H", q)); s = (s & 65535) + (s >> 16); s = (s & 65535) + (s >> 16); bad += s != 65535
        raw[i] = ((m[i+h+12] & 1) << 8 | m[i+h+13], m[i+1] & 3)
    c = collections.defaultdict(collections.Counter); keep = {}
    for p, f, _ in pe.walk(path):
        if f.proto == 6 and f.src == "10.0.1.2":
            k = keep.setdefault(id(f), [f, 0, 0]); s = 1 if p.src == f.src and p.sport == f.sport else 2; k[s] += 1
            if k[s] <= 3: c[s, k[s]][raw[p.ip]] += 1
    return {k: set(v) for k, v in c.items()}, bad
for arm, real in (("new2", "accurate"), ("old2", "classic"), ("new1", "srv0")):
    with tempfile.TemporaryDirectory() as d:
        q = d + "/x.pcap"; shutil.copyfile(L / "off_rc.pcap", q); r = A.edit(q, "10.0.1.2", arm); a, bad = look(q); b, _ = look(L / f"{real}_rc.pcap")
        assert bad == 0, bad; assert a == b, (arm, {k: (a[k], b.get(k)) for k in a if a[k] != b.get(k)}); assert os.path.getsize(q) == os.path.getsize(L / "off_rc.pcap"); print(arm, "same flags and ECN bits as the real", real, "connections, first 3 packets of each side;", r, "wrong checksums", bad)
