"""Give stored TCP flows of one side the flags a normal Linux 7.3 client and server send (measured in lab_2026-12-23/out/ecn_check). No option is added, no length changes.
new1 = accurate-ECN client, old server: only the client's SYN changes. new2 = both ends accurate ECN. old2 = both ends classic ECN. Checksums kept right."""
import mmap, struct
import battery, pcapedit as pe
ARMS = ("new1", "new2", "old2")


def edit(path, who, arm):
    """edits path in place. returns flows, packets changed"""
    F = {}; n = 0
    for p, f, _ in pe.walk(path):
        if f.proto == 6 and f.src.startswith(who): F.setdefault(id(f), [f, []])[1].append((p.t, p.ip, p.src == f.src and p.sport == f.sport))
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for f, x in F.values():
            first = True
            for _, ip, client in sorted(x):
                t = ip + (m[ip] & 15) * 4; w = struct.unpack_from("!H", m, t + 12)[0]; fl = w & 63; syn, ack, rst = fl & 2, fl & 16, fl & 4; data = (m[ip+2] << 8 | m[ip+3]) - (t - ip) - (w >> 12) * 4
                ace = ect = None
                if syn and not ack: ace = {"new1": 7, "new2": 7, "old2": 3}[arm] if client else None
                elif arm != "new1" and syn and ack: ace = None if client else {"new2": 2, "old2": 1}[arm]
                elif arm == "new2" and not rst:
                    ace, ect = 5, 2
                    if client and first: ace = 2
                    first = first and not client
                elif arm == "old2" and data > 0 and not rst: ect = 2
                k = 0
                if ace is not None: k += battery.word(m, t + 12, w & ~0x1C0 | ace << 6, t + 16)
                if ect is not None: k += battery.word(m, ip, (m[ip] << 8 | m[ip+1]) & ~3 | ect, ip + 10)
                n += k > 0
    return len(F), n
