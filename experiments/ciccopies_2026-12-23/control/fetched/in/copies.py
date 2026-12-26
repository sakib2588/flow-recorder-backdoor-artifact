"""Copies of the first attacker packet in one CIC-IDS-2017 day. Read only. usage: copies.py CAPTURE.pcap OUT.json"""
import collections, json, mmap, os, sys, time, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import pcapedit as pe
ATT = "175.45.176.0"; cap = sys.argv[1]; t0 = time.time(); h = open(cap, "rb"); m = mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ)
def key(i):
    n = m[i + 2] << 8 | m[i + 3]; b = bytearray(m[i:i + n]); b[8] = 0; b[10:12] = b"\0\0"; return bytes(b)
def seg(i):                                                        # TCP sequence number, flags, IP length
    j = i + (m[i] & 15) * 4; return m[j + 4:j + 8], m[j + 13], m[i + 2:i + 4]
F = {}
for p, f, _ in pe.walk(cap):
    if f.proto == 6 and f.src == ATT and p.src == ATT and p.sport == f.sport:
        e = F.setdefault(id(f), [f, 0, []]); e[1] += 1
        if len(e[2]) < 8 or p.t < e[2][-1][0]: e[2].append((p.t, p.ip, p.ttl)); e[2].sort(); del e[2][8:]
R = collections.Counter(); gaps = []; ttl = collections.Counter(); port = collections.Counter()
for f, n, q in F.values():
    R["flows"] += 1
    if n < 2: continue
    R["flows2"] += 1; k, s = key(q[0][1]), seg(q[0][1]); c = [x for x in q[1:] if key(x[1]) == k]
    if c: R["copy"] += 1; R["copy_is_packet2"] += key(q[1][1]) == k; gaps.append(c[0][0] - q[0][0]); ttl[c[0][2] - q[0][2]] += 1; port[f.dport] += 1
    elif any(seg(x[1]) == s for x in q[1:]): R["retransmission"] += 1
last = collections.deque(maxlen=5); tot = dup = 0
for mm, t, d, c, size, link in pe.frames(cap):
    x = (size, zlib.crc32(mm[d:d + c])); tot += 1; dup += x in last; last.append(x)
gaps.sort(); g = lambda a: round(gaps[int(a * (len(gaps) - 1))], 6) if gaps else None
r = dict(day=os.path.basename(cap), **R, share_copy=R["copy"] / max(1, R["flows2"]), gap_seconds=[g(0), g(.5), g(1)], ttl_step=dict(ttl), ports=port.most_common(5), packets=tot, repeat_in_5=dup, repeat_share=dup / tot, minutes=round((time.time() - t0) / 60, 1))
json.dump(r, open(sys.argv[2], "w"), indent=1, default=str); print(json.dumps(r, default=str), flush=True)
