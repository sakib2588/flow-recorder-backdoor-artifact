"""Made-up captures with results worked out by hand from the source. No recorder runs here."""
import pathlib, struct, sys, tempfile; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import nfsim, tstatsim
C, S = b"\x0a\0\0\1", b"\x0a\0\0\2"
def pk(t, out, fl, sq, ak=0, data=0, ttl=64, win=100, i=7, sp=1000):
    a, b, p, q = (C, S, sp, 80) if out else (S, C, 80, sp); n = 40 + data; us = round(t * 1e6)
    x = b"\0" * 12 + b"\x08\0" + struct.pack("!BBHHHBBH", 0x45, 0, n, i, 0, ttl, 6, 0) + a + b + struct.pack("!HHIIBBHHH", p, q, sq, ak, 0x50, fl, win, 0, 0) + b"x" * data
    return struct.pack("<IIII", us // 10**6, us % 10**6, len(x), len(x)) + x
def run(mod, *p):
    f = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False); f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(p)); f.close(); r = mod.rows(f.name); pathlib.Path(f.name).unlink(); return sorted(r.elements())
def two(*p): return [x for q in p for x in (pk(*q[0], **q[1]), pk(q[0][0] + 1e-5, *q[0][1:], **q[1]))]              # every packet twice, 10 microseconds apart
K = dict
talk = [((1, 1, 2, 10), K(i=1)), ((1.01, 0, 18, 50, 11), K(i=2)), ((1.02, 1, 16, 11, 51), K(i=3)), ((1.03, 1, 24, 11, 51, 5), K(i=4)), ((1.04, 0, 16, 51, 16), K(i=5))]
bye = [((2, 1, 17, 16, 51), K(i=6)), ((2.01, 0, 17, 51, 17), K(i=7)), ((2.02, 1, 16, 17, 52), K(i=8))]
one = lambda q: [pk(*a, **k) for a, k in q]
# nfpcapd
r = run(nfsim, *one(talk)); assert len(r) == 2 and [x[6] for x in r] == [3, 2] and r[0][8] == 2 | 16 | 24 and r[0][9:11] == (64, 64)
assert r[0][11:] == (10000, 10000, 10000)                                              # client, server, application latency: ACK of the client after 10 ms, answer after 10 ms, the next server packet 10 ms after the data
r = run(nfsim, *two(*talk)); assert r[0][6] == 6 and r[0][11:] == (0, 10000, 10000)    # with doubled packets the second SYN+ACK fills the application latency and the client latency is never set
r = run(nfsim, *one(talk + bye)); assert len(r) == 3 and sorted(x[6] for x in r) == [1, 3, 4]    # each FIN ends its own record, the last ACK opens a new one
r = run(nfsim, *one(talk), pk(1.05, 1, 16, 16, 51, ttl=60)); assert r[0][9:11] == (60, 64)
r = run(nfsim, *one(talk), pk(1.05, 1, 0x90, 16, 51)); assert r[0][8] & 0x80
r = run(nfsim, pk(1, 1, 2, 10), pk(30, 1, 16, 11), pk(100, 1, 16, 11)); assert [x[6] for x in r] == [3]                    # the clock is checked after a packet, so 70 s of silence alone do not split a flow
r = run(nfsim, pk(1, 1, 2, 10), pk(30, 1, 16, 11), pk(95, 1, 2, 9, sp=2000), pk(100, 1, 16, 11)); assert sorted(x[6] for x in r) == [1, 1, 2]    # another flow's packet moves the clock
r = run(nfsim, *[pk(1 + 25 * k, 1, 16, 11) for k in range(8)]); assert [x[6] for x in r] == [6, 2] or [x[6] for x in r] == [5, 3]
# Tstat: positions 4,5 packets, 6,7 times, 8 complete, 9-14 more times, then per side rmin rmax rsum rsum2 rcount lo hi ws wmax wmin wzero bad cls mcount msizes push its its_sum its_sum2
LO, HI, WMAX, WMIN, CLS, MC, PUSH = 20, 21, 23, 24, 27, 28, 30
r = run(tstatsim, *one(talk + bye)); assert len(r) == 1 and r[0][8] is True and r[0][4:6] == (5, 3) and r[0][CLS] == (0,) * 8 and r[0][PUSH] == 1 and r[0][MC] == 1
d = two(*(talk + bye)); r = run(tstatsim, *d); assert len(r) == 1 and r[0][8] and r[0][4:6] == (9, 6) and r[0][CLS] == (0, 0, 0, 0, 3, 0, 0, 0)      # the second copy of the last ACK is ignored, SYN, data and FIN count as network duplicates
def edit(k, **ch): q = [(a, dict(b)) for x in talk + bye for a, b in (x, ((x[0][0] + 1e-5,) + x[0][1:], x[1]))]; q[k][1].update(ch); return [pk(*a, **b) for a, b in q]
assert edit(0) == d
r = run(tstatsim, *edit(0, i=0)); assert r[0][CLS] == (1, 0, 0, 0, 2, 0, 0, 0)          # another IP id on the first copy of the SYN: no longer a network duplicate, class unknown
r = run(tstatsim, *edit(1, ttl=60)); assert r[0][LO:HI + 1] == (60, 64)
assert run(tstatsim, *edit(15, ttl=60, win=101)) == run(tstatsim, *d)                    # an edit of the very last copy is lost
r = run(tstatsim, *edit(14, ttl=60)); assert r[0][LO] == 60
r = run(tstatsim, *edit(4, win=101)); assert r[0][WMAX] == 101 and r[0][WMIN] == 100
r = run(tstatsim, *one(talk)); assert r[0][8] is False and len(r[0]) == 15               # no end seen: core columns only
r = run(tstatsim, *one(talk), pk(1.5, 0, 20, 51, 16), pk(1.6, 0, 20, 51, 16)); assert len(r) == 1 and r[0][8] is True   # a reset ends the connection, later packets belong to none
r = run(tstatsim, pk(1, 1, 2, 10), pk(1.1, 1, 24, 11, 51, 5)); assert len(r) == 1 and r[0][8] is False and r[0][4] == 1    # half duplex rule
assert run(tstatsim, pk(1, 1, 16, 10)) == []                                             # no SYN, no record
r = run(tstatsim, *one(talk), pk(1.05, 1, 24, 16, 51, 5, i=9), pk(1.06, 1, 24, 16, 51, 5, i=10), *[pk(t + 1, o, f, q + (5 if o else 0), a + (0 if o else 5), i=11) for (t, o, f, q, a), _ in bye]); assert r[0][CLS][4] == 0 and sum(r[0][CLS]) == 1   # sent again with a new id: not a network duplicate
print("all checks pass")
