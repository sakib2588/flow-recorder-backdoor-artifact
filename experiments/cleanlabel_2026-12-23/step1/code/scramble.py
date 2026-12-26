"""Harmless-replay twins: in every TCP flow that the attacker starts, each payload byte of both directions is replaced through one random byte table per flow
(never a byte by itself), so lengths, times, headers, repeats and the byte histogram stay and the contents are lost. TCP checksums are kept right by the difference
of the word sums. A flow with an IP fragment is left alone and counted. usage as a module: twins(BASE, ATTACKER) then scramble(PATH, flows)"""
import mmap, struct, sys, zlib, random
sys.dont_write_bytecode = True
import pcapedit as pe


def table(f):
    """a byte table without fixed points, set by the flow's addresses and ports"""
    r = random.Random(zlib.crc32(f"{f.src}|{f.sport}|{f.dst}|{f.dport}|{f.t0:.6f}".encode())); o = list(range(256)); r.shuffle(o); t = bytearray(256)
    for a, b in zip(o, o[1:] + o[:1]): t[a] = b                                  # one cycle through all 256 values, so no byte maps to itself
    return bytes(t)


def total(b):
    if len(b) & 1: b = b + b"\0"
    return sum(struct.unpack(f"!{len(b) // 2}H", b))


def flows(base, attacker):
    """per attacker-started TCP flow: [flow, all packet offsets, time-ordered client offsets]"""
    x = {}
    for p, f, _ in pe.walk(base):
        if f.proto == 6 and f.src.startswith(attacker):
            v = x.setdefault(id(f), [f, [], []]); v[1].append(p.ip)
            if p.src == f.src and p.sport == f.sport: v[2].append((p.t, p.ip))
    for v in x.values(): v[2] = [i for _, i in sorted(v[2])]
    return list(x.values())


def scramble(path, fl):
    """returns packets changed, payload bytes changed, flows with a fragment (left alone)"""
    ends = {}
    for m, t, d, cap, size, link in pe.frames(path): ends[d + (14 if link == 1 else 16)] = d + cap
    n = by = skipped = 0
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for f, every, _ in fl:
            if any((m[i + 6] & 63) << 8 | m[i + 7] for i in every if True): skipped += 1; continue
            tab = table(f)
            for i in every:
                t = i + (m[i] & 15) * 4; a = t + (m[t + 12] >> 4) * 4; z = min(i + (m[i + 2] << 8 | m[i + 3]), ends[i])
                if z <= a: continue
                old = m[a:z]; new = old.translate(tab); m[a:z] = new; c = (~(m[t + 16] << 8 | m[t + 17]) & 0xFFFF) + total(new) - total(old)
                c %= 0xFFFF; struct.pack_into("!H", m, t + 16, ~c & 0xFFFF); n += 1; by += z - a
    return n, by, skipped
