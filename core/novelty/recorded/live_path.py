"""Live forwarding path, the router question without the RouterOS password (2026-12-21).

Four real Linux forwarding hops (network namespaces, ip_forward=1, built rootless by live_path.sh) carry the attacker-sent packets of real
UNSW-NB15 traffic, plain and with one field edited (battery captures). tcpdump records the packets leaving every hop. This script:

  send IN.pcap IFACE DSTMAC N        inject the first N attacker-sent IPv4 TCP frames (src 175.45.176.*, full length only) into IFACE
  diff OUTDIR N                       per variant and hop: delivered share; every byte forwarding changed besides TTL and IP checksum;
                                      and whether each edited packet still differs from its plain twin in exactly the same way after k hops

Scope (state it in the paper): Linux kernel forwarding, not vendor routers; no NAT, no MSS clamping, no queuing policy. Packets only, no
recorder: the recorder step stays offline and is justified only if forwarding changes nothing but TTL and checksum.
"""
import json, os, socket, struct, sys, time

ATT = bytes([175, 45, 176])


def frames(path):
    with open(path, "rb") as f:
        g = f.read(24); e = "<" if g[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        lt = struct.unpack(e + "I", g[20:24])[0]; assert lt in (1, 113), f"link type {lt}"   # 113 = Linux cooked capture (UNSW-NB15 files)
        while True:
            h = f.read(16)
            if len(h) < 16: return
            _, _, cap, orig = struct.unpack(e + "IIII", h); b = f.read(cap)
            if lt == 113: b = bytes(12) + b[14:]                              # cooked header (16 bytes, protocol at 14) -> Ethernet layout, IP unchanged
            yield b, cap == orig


def attacker_tcp(path, n):
    out = []
    for b, full in frames(path):
        if not full or len(b) < 54 or b[12:14] != b"\x08\x00": continue
        ip = b[14:]
        if ip[0] >> 4 != 4 or ip[9] != 6 or ip[12:15] != ATT: continue
        out.append(b)
        if len(out) >= n: break
    return out


def key(b):
    ip = b[14:]; ihl = (ip[0] & 15) * 4; t = ip[ihl:]
    return ip[12:20] + ip[4:6] + t[0:12]                                       # addresses, IP id, ports, seq, ack


def l3(b):
    ip = bytearray(b[14:]); ln = struct.unpack(">H", ip[2:4])[0]; return ip[:ln]


def changes(a, b):
    """offsets where two IP packets differ, with the signed byte change; TTL (8) and IP checksum (10, 11) reported separately"""
    if len(a) != len(b): return {"len": len(b) - len(a)}
    return {i: b[i] - a[i] for i in range(len(a)) if a[i] != b[i]}


def send(pcap, iface, dstmac, n):
    fr = attacker_tcp(pcap, n); s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((iface, 0))
    src = open(f"/sys/class/net/{iface}/address").read().strip(); hdr = bytes.fromhex(dstmac.replace(":", "")) + bytes.fromhex(src.replace(":", ""))
    for i, b in enumerate(fr):
        s.send(hdr + b[12:])
        if i % 100 == 99: time.sleep(0.002)                                    # about 50k packets per second at most; veth queues stay short
    print(json.dumps({"sent": len(fr), "pcap": os.path.basename(pcap)}), flush=True)


def diff(outdir, n):
    variants = sorted(f[:-5] for f in os.listdir(os.path.join(outdir, "in")) if f.endswith(".pcap"))
    sent = {v: {key(b): l3(b) for b in attacker_tcp(os.path.join(outdir, "in", v + ".pcap"), n)} for v in variants}
    rep = {}
    for v in variants:
        for k in (1, 2, 3, 4):
            p = os.path.join(outdir, "cap", f"{v}.hop{k}.pcap")
            got = {}
            for b, full in frames(p):
                if len(b) >= 54 and b[12:14] == b"\x08\x00" and b[14 + 9] == 6 and b[14 + 12:14 + 15] == ATT: got.setdefault(key(b), l3(b))
            r = {"sent": len(sent[v]), "delivered": sum(1 for x in sent[v] if x in got)}
            other, ttl = {}, {}
            for x, a in sent[v].items():
                if x not in got: continue
                c = changes(a, got[x]); ttl[str(c.get(8, 0))] = ttl.get(str(c.get(8, 0)), 0) + 1
                for o in c:
                    if o not in (8, 10, 11): other[str(o)] = other.get(str(o), 0) + 1
            r["ttl_change_hist"] = ttl; r["other_changed_offsets"] = other            # expected: TTL -k on all, nothing else
            rep[f"{v}|hop{k}"] = r
    for v in variants:                                                          # edit survival against the plain twin
        if v == "plain": continue
        for k in (1, 2, 3, 4):
            gp = {}; gv = {}
            for name, store in (("plain", gp), (v, gv)):
                for b, full in frames(os.path.join(outdir, "cap", f"{name}.hop{k}.pcap")):
                    if len(b) >= 54 and b[12:14] == b"\x08\x00" and b[14 + 9] == 6 and b[14 + 12:14 + 15] == ATT: store.setdefault(key(b), l3(b))
            edited = [x for x in sent[v] if x in sent["plain"] and changes(sent["plain"][x], sent[v][x]).keys() - {10, 11}]
            same = lost = differ = 0
            for x in edited:
                if x not in gp or x not in gv: lost += 1; continue
                before = {o: d for o, d in changes(sent["plain"][x], sent[v][x]).items() if o not in (10, 11)}
                after = {o: d for o, d in changes(gp[x], gv[x]).items() if o not in (10, 11)}
                if before == after: same += 1
                else: differ += 1
            rep[f"{v}|hop{k}"].update(edited_packets=len(edited), edit_preserved=same, edit_altered=differ, edit_not_delivered=lost)
    json.dump(rep, open(os.path.join(outdir, "live_path_report.json"), "w"), indent=1)
    for kk, r in rep.items():
        print(kk, json.dumps(r))


if __name__ == "__main__":
    if sys.argv[1] == "send": send(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
    elif sys.argv[1] == "diff": diff(sys.argv[2], int(sys.argv[3]))
