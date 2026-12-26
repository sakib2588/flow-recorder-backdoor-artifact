"""Does the recorder notice a TTL change on packet 1, on packet 2, or on the last packet of a flow? Same capture, one change at a time, recorded again.
usage: first_packet_test.py CAPTURE WORKDIR {clean|raw|only} SOURCE_PREFIX   (only = keep just the packets of that address; prefix "any" = every flow)"""
import sys, os, shutil, mmap, collections, pathlib
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import pcapedit as pe, recorder
src, work, mode = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]; work.mkdir(parents=True); base = str(work / "base.pcap")
if mode == "clean": print("kept, dropped", pe.keep_incoming(src, base))
elif mode == "only":
    import struct
    with open(base, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)); who = sys.argv[4]
        import socket; a = socket.inet_aton(who)
        for m, t, d, cap, size, link in pe.frames(src):
            if m[d + 26:d + 30] == a or m[d + 30:d + 34] == a: f.write(struct.pack("<IIII", int(t), min(999999, round((t - int(t)) * 1e6)), cap, size)); f.write(m[d:d + cap])
else: shutil.copyfile(src, base)

def table(cap, tag):
    d = recorder.record(cap, work / tag); q = recorder.columns(d); shutil.rmtree(d); C = [c for c in recorder.COLUMNS]
    return collections.Counter(zip(*[q[c] for c in C])), q

sent = collections.defaultdict(list)                                  # packets each flow's source sent, in time order
for p, f, _ in pe.walk(base):
    if p.src == f.src and p.sport == f.sport: sent[id(f)].append((p.t, p.ip, p.ttl, f))
flows = [sorted(v, key=lambda x: x[0]) for v in sent.values()]; flows = [v for v in flows if sys.argv[4] == "any" or v[0][3].src.startswith(sys.argv[4])]
print("chosen flows", len(flows), "with 1 packet", sum(len(v) == 1 for v in flows), "2", sum(len(v) == 2 for v in flows), "3 or more", sum(len(v) > 2 for v in flows))
recorder.wake(); t0, _ = table(base, "r0"); t1, _ = table(base, "r1"); print("no edit, recorded again: rows that differ", sum((t0 - t1).values()))
for name, pick, need in (("packet 1", 0, 1), ("packet 2", 1, 2), ("packet 3", 2, 3), ("last packet", -1, 3)):
    cap = str(work / "edit.pcap"); shutil.copyfile(base, cap); n = 0
    with open(cap, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for v in flows:
            if len(v) >= need: _, i, ttl, _ = v[pick]; pe._set_ttl(m, i, pe.nudge(ttl)); n += 1
    t, q = table(cap, "e"); new = t - t0; ix = {c: k for k, c in enumerate(recorder.COLUMNS)}; old = t0 - t
    print(f"{name}: edited {n} flows, changed rows {sum(new.values())}; new (MIN_TTL, MAX_TTL)", collections.Counter((r[ix['MIN_TTL']], r[ix['MAX_TTL']]) for r in new.elements()).most_common(4))
    os.remove(cap)
shutil.rmtree(work)
