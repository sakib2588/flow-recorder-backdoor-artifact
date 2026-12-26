"""Reading only: flags, payload and time of the client packet that ends the TCP handshake. Same walk as ackrule.py, no recorder."""
import os, sys, collections, struct, json
sys.dont_write_bytecode = True; sys.path.insert(0, os.environ["B_W"]); import pcapedit as pe
N = 1_484_595; S = {}; n = 0; m = None
def payload(d, ip, ):
    tl = struct.unpack_from("!H", d, ip + 2)[0]; ihl = (d[ip] & 15) * 4; return tl - ihl - (d[ip + ihl + 12] >> 4) * 4
import mmap
h = open(sys.argv[1], "rb"); mm = mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ)
for p, f, _ in pe.walk(sys.argv[1]):
    n += 1
    if n > N: break
    if f.proto != 6: continue
    s = S.setdefault(id(f), [f, 0, None, None, None, None]); cl = p.src == f.src and p.sport == f.sport
    if cl and p.flags & 0x12 == 2: s[1] = max(s[1], 1)
    elif not cl and p.flags & 0x12 == 0x12 and s[1] == 1: s[1] = 2; s[3] = p.t
    elif cl and s[1] == 2 and s[2] is None: s[2] = p.flags; s[4] = p.t; s[5] = payload(mm, p.ip)
key = collections.Counter(f"{s[0].src}|{s[0].sport}|{s[0].dst}|{s[0].dport}" for s in S.values())
use = [s for s in S.values() if s[2] is not None and key[f"{s[0].src}|{s[0].sport}|{s[0].dst}|{s[0].dport}"] == 1]
odd = [s for s in use if s[2] != 0x10]; ack = [s for s in use if s[2] == 0x10]
print("packets", min(n, N), "| plain ACK", len(ack), "| other flags", len(odd))
print("other flags, payload bytes:", collections.Counter((hex(s[2]), "data" if s[5] > 0 else "no data") for s in odd))
print("plain ACK, payload:", collections.Counter("data" if s[5] > 0 else "no data" for s in ack))
dt = sorted((s[4] - s[3]) * 1e6 for s in ack); print("plain ACK, microseconds from SYN-ACK to ACK, 15 shortest:", [round(x, 1) for x in dt[:15]], "| at or under 1:", sum(x <= 1 for x in dt), "| under 2:", sum(x < 2 for x in dt), "| median", round(dt[len(dt) // 2]))
print("other flags, same time:", [round((s[4] - s[3]) * 1e6) for s in odd][:30])
