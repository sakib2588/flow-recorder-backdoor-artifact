"""real capture, 1.2 million-byte class check: headers, lengths and times equal, every payload byte changed, checksums as good as before, histogram kept"""
import collections, math, os, pathlib, shutil, sys
sys.path[:0] = [os.environ["C4_ROOT"] + "/novelty/recorded", str(pathlib.Path(__file__).parents[1] / "code")]; import pcapedit as pe, scramble as S
src, w = sys.argv[1], pathlib.Path(sys.argv[2]); new = w / "s.pcap"; shutil.copyfile(src, new); fl = S.flows(src, "175.45.176."); r = S.scramble(new, fl); print("flows", len(fl), "packets, bytes, skipped", r)
A, B = open(src, "rb").read(), open(new, "rb").read(); assert len(A) == len(B); ends = {d + (14 if l == 1 else 16): d + c for _, _, d, c, _, l in pe.frames(src)}
def csum(b, i, z):
    n = (b[i+2] << 8 | b[i+3]); t = i + (b[i] & 15)*4
    if i + n > z: return None
    s = S.total(b[i+12:i+20]) + 6 + (i + n - t) + S.total(b[t:i+n])
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF
inside, ok = [], collections.Counter(); H = 0
for f, ev, cl in fl:
    if any((A[i+6] & 63) << 8 | A[i+7] for i in ev): continue
    ha, hb = collections.Counter(), collections.Counter()
    for i in ev:
        t = i + (A[i] & 15)*4; a = t + (A[t+12] >> 4)*4; z = min(i + (A[i+2] << 8 | A[i+3]), ends[i]); z = max(z, a); assert all(x != y for x, y in zip(A[a:z], B[a:z])); assert A[i:t+16] == B[i:t+16] and A[t+18:a] == B[t+18:a]
        inside += [(t+16, t+18), (a, z)]; ha.update(A[a:z]); hb.update(B[a:z]); ok[(csum(A, i, ends[i]), csum(B, i, ends[i]))] += 1
    assert sorted(ha.values()) == sorted(hb.values()); H += 1
inside.sort(); pos = 0
for a, z in inside:
    if a > pos: assert A[pos:a] == B[pos:a]
    pos = max(pos, z)
assert A[pos:] == B[pos:]; print("checksum right before, after:", dict(ok), "| flows with equal histograms", H, "| all other bytes equal")
