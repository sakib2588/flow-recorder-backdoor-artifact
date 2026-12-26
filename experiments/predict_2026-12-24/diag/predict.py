"""Count, from raw packets alone, the records that each of the 21 battery edits changes in four flow recorders.
No recorder is run and no recording is read. Standard library and pcapedit.py (the battery's own packet reader) only.

usage: predict.py CAPTURE CLIENT_PREFIX OUT.json [REC_DIR]

Each recorder is a small model with two parts. The first part cuts the packets of one address and port pair into records.
The second part fills the fields that an edit can move, each from the packets the recorder reads for it.
The model table is built from the plain packets and from the packets with one edit applied in memory. The rows of the
edited table that are not in the plain table are counted, exactly as battery.py counts real tables.
PARAMS lists every number in the models as a setting (a value we gave the recorder), a default of the recorder,
or a fitted value (chosen on the development captures). Only fitted values are free numbers."""
import sys, json, struct, collections, os, math
C = collections.Counter
PLACES = {"1": 0, "2": 1, "3": 2, "last": -1, "all": None}
EDITS = [("ttl", k) for k in PLACES] + [("window", k) for k in ("1", "2", "last", "all")] + [("dscp", k) for k in ("1", "2", "all")] + [("cwr flag", k) for k in ("1", "2", "last")] + [("push flag", k) for k in ("2", "last")] + [("ip id", k) for k in ("1", "all")] + [("delay 1 ms", k) for k in ("2", "last")]
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 1, 2, 4, 8, 16, 32, 64, 128
M = 10**6
PARAMS = {   # name: [value, kind, source]
    "nprobe lifetime s": [120, "setting", "-t 120 in recorder.py"],
    "nprobe idle s": [60, "setting", "-d 60 in recorder.py"],
    "nprobe wait after close s": [10, "fitted", "SMB capture: 2,080 new records from 11.1 s on, 6,046 joins up to 7.9 s, so 8, 9 and 10 fit alike"],
    "nfstream idle s": [60, "setting", "idle_timeout=60 in battery.py"],
    "nfstream active s": [120, "setting", "active_timeout=120 in battery.py"],
    "goflows idle s": [300, "setting", "feature file of the battery"],
    "goflows active s": [1800, "setting", "feature file of the battery"],
    "argus report s": [5, "default", "status report time of Argus, not set by us, seen in the development tables"],
    "argus forgets a connection s": [60, "fitted", "245 flows on a port pair used before: CWR on the SYN changed the rows of all 18 with a gap under 60 s, of 4 of 16 from 60 to 90 s, of none of 211 beyond"],
}
OFF_SWITCH = {"nprobe lifetime s": 10**9, "nprobe idle s": 10**9, "nfstream idle s": 10**9, "nfstream active s": 10**9}   # for the second count "with our time settings switched off"
def V(name): return PARAMS[name][0]

# ---------------------------------------------------------------------------------------------------------------- packets
# 0 index in file, 1 time in microseconds, 2 src, 3 dst, 4 sport, 5 dport, 6 proto, 7 ttl, 8 tos, 9 ip id, 10 flags, 11 window,
# 12 seq, 13 ack, 14 ip length, 15 payload bytes, 16 seconds as stored, 17 fraction as stored, 18 offset of the IP header, 19 side
I, US, SRC, DST, SP, DP, PROTO, TTL, TOS, IPID, FL, WIN, SEQ, ACKN, IPLEN, PAY, SEC, FRAC, OFF, SIDE, NFT = range(21)

def stamp(sec, frac, unit): return sec * M + (frac if unit == 1e-6 else frac // 1000)

def read(path, pe):
    """Every IPv4 packet in FILE ORDER, as pcapedit.packets yields them, with a few more header fields. Classic captures only, as battery.py needs."""
    with open(path, "rb") as h: magic = h.read(4)
    if magic not in pe.MAGIC: raise ValueError("classic capture needed (battery.py edits the record header in place)")
    e, unit = pe.MAGIC[magic]; out = []; clock = 0
    for m, t, d, cap, size, link in pe.frames(path):
        if link not in (1, 113): raise ValueError(f"link type {link} not supported")
        pos = d + cap; i = d + (14 if link == 1 else 16); kind = m[i - 2:i]
        while kind in (b"\x81\x00", b"\x88\xa8") and i + 4 <= pos: i += 4; kind = m[i - 2:i]
        if kind != b"\x08\x00" or i + 20 > pos: continue
        h = (m[i] & 15) * 4
        if h < 20: continue
        proto = m[i + 9]; frag = (m[i + 6] & 31) << 8 | m[i + 7]; j = i + h; sp = dp = fl = w = seq = ack = 0; iplen = m[i + 2] << 8 | m[i + 3]; pay = max(0, iplen - h)
        if not frag and proto in (6, 17) and j + 4 <= pos:
            sp, dp = m[j] << 8 | m[j + 1], m[j + 2] << 8 | m[j + 3]
            if proto == 6 and j + 16 <= pos:
                fl, w = m[j + 13], m[j + 14] << 8 | m[j + 15]; seq, ack = struct.unpack_from("!II", m, j + 4); pay = max(0, iplen - h - (m[j + 12] >> 4) * 4)
            elif proto == 17: pay = max(0, iplen - h - 8)
        s, frac = struct.unpack_from(e + "II", m, d - 16); src, dst = bytes(m[i + 12:i + 16]), bytes(m[i + 16:i + 20])
        us = stamp(s, frac, unit); clock = max(clock, us // 1000)                # NFT: the clock of NFStream in ms, which never runs back (file order)
        out.append([len(out), us, src, dst, sp, dp, -1 if frag else proto, m[i + 8], m[i + 1], m[i + 4] << 8 | m[i + 5], fl, w, seq, ack, iplen, pay, s, frac, i, (src, sp), clock])
    return out, unit

def battery_flows(path, who, pe, P):
    """The battery's own choice of flows (battery.py, make): TCP flows that a client address starts, four or more client packets, sorted by time."""
    at = {p[OFF]: p[I] for p in P}; sent = {}; keep = []
    for p, f, _ in pe.walk(path):
        if f.src.startswith(who) and p.src == f.src and p.sport == f.sport: sent.setdefault(id(f), [f, []])[1].append((p.t, p.ip, p.proto == 6)); keep.append(f)
    fl = [sorted(v[1]) for v in sent.values()]
    return [[at[i] for _, i, _ in v] for v in fl if len(v) >= 4 and v[0][2]]

def nudge(ttl): return ttl + 1 if ttl < 128 else ttl - 1

def edit_packet(p, kind, unit):
    """One packet with the edit of battery.py, apply(). Returns None when no byte changes."""
    q = list(p)
    if kind == "ttl": q[TTL] = nudge(q[TTL])
    elif kind == "dscp": q[TOS] ^= 0x20
    elif kind == "ip id": q[IPID] ^= 1
    elif kind.startswith("delay"): u = q[FRAC] + 1000; q[SEC], q[FRAC] = q[SEC] + u // M, u % M; q[US] = stamp(q[SEC], q[FRAC], unit)
    elif q[PROTO] != 6: return None
    elif kind == "window": q[WIN] = q[WIN] + 1 if q[WIN] < 65535 else q[WIN] - 1
    else:
        bit = CWR if kind == "cwr flag" else PSH
        if q[FL] & bit: return None
        q[FL] |= bit
    return q

def key(p):
    a, b = (p[SRC], p[SP]), (p[DST], p[DP]); return (p[PROTO], a, b) if a < b else (p[PROTO], b, a)

def band(ttl):
    """TTL counter range of the wide nProbe template. A range holds its upper border."""
    for n, top in enumerate((1, 5, 32, 64, 96, 128, 160, 192, 224, 255)):
        if ttl <= top: return n
    return 9

# ---------------------------------------------------------------------------------------------------------------- nProbe
def nprobe_cut(v):
    """Records of one pair. Times are compared in whole seconds, as the 120 s cut shows (2,768 cuts, none against this form).
    A record ends when a packet comes more than 120 whole seconds after its first packet, when one side that has sent in this
    record has been silent for more than 60 whole seconds, or more than the waiting time after the connection was closed
    (a FIN from both sides, or a FIN and a reset)."""
    life, idle, wait = V("nprobe lifetime s"), V("nprobe idle s"), V("nprobe wait after close s"); out = []; r = None
    for p in v:
        s = p[US] // M
        if r is not None and (s - r["s0"] > life or any(s - x > idle for x in r["last"].values()) or (r["closed"] and s - r["any"] > wait)): r = None
        if r is None: r = {"p": [], "s0": s, "last": {}, "fin": set(), "rst": False, "closed": False}; out.append(r)
        r["p"].append(p); r["last"][p[SIDE]] = s; r["any"] = s
        if p[FL] & FIN: r["fin"].add(p[SIDE])
        if p[FL] & RST: r["rst"] = True
        r["closed"] = len(r["fin"]) == 2 or bool(r["fin"] and r["rst"])
    return [r["p"] for r in out]

def repeats(w):
    """Retransmitted packets and bytes of one side. A packet counts when it equals the packet before it in sequence number, flags,
    window and length and carries data, a SYN, a FIN or a reset, or when it carries data below the highest sequence number seen and
    does not repeat the sequence number of the packet before it. The IP id is not used here: a form in which a packet with data
    counts only when its IP id is higher than that of the packet before it fits the slowloris table with the IP id edit and fails
    the stored hulk count, so it is left out (RULES_PREDICT.md, Section 5.1)."""
    n = b = 0; prev = None; hi = None
    for p in w:
        ln = p[PAY] + (1 if p[FL] & (SYN | FIN) else 0)
        if prev is not None:
            same = (p[SEQ], p[FL], p[WIN], p[PAY]) == (prev[SEQ], prev[FL], prev[WIN], prev[PAY]) and (p[PAY] > 0 or p[FL] & (SYN | FIN | RST))
            below = hi is not None and (p[SEQ] - hi) % 2**32 > 2**31 and p[PAY] > 0 and p[SEQ] != prev[SEQ]
            if same or below: n += 1; b += p[IPLEN]
        e = (p[SEQ] + ln) % 2**32
        if hi is None or (e - hi) % 2**32 < 2**31: hi = e
        prev = p
    return n, b

NPROBE_FIELDS = ["start ms", "end ms", "MIN_TTL", "MAX_TTL", "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "RETRANSMITTED_IN_PKTS", "RETRANSMITTED_IN_BYTES",
                 "RETRANSMITTED_OUT_PKTS", "RETRANSMITTED_OUT_BYTES", "DURATION_IN", "DURATION_OUT", "seconds in", "seconds out", "ttl counters"]
def nprobe_row(seg):
    """The record belongs to the side that sent its first packet. MIN_TTL and MAX_TTL read every packet of that side but its first.
    The largest window reads every packet of a side. The flag fields are the union over a side. The last entry (TTL counters) is a field
    of the wide template only and is left out of the judged count."""
    a = [p for p in seg if p[SIDE] == seg[0][SIDE]]; b = [p for p in seg if p[SIDE] != seg[0][SIDE]]; tcp = seg[0][PROTO] == 6; ttl = [p[TTL] for p in a[1:]]; s0 = seg[0][US] // M
    fa = fb = 0
    for p in a: fa |= p[FL]
    for p in b: fb |= p[FL]
    ra = repeats(a) if tcp else (0, 0); rb = (0, 0); ms = lambda p: p[US] // 1000       # the count of the other side follows a rule we did not find (the model was wrong in 1,264 of 7,557 slowloris records), so it is left out
    sec = lambda w: tuple(sorted(C(p[US] // M - s0 for p in w).items()))
    return (ms(seg[0]), max(ms(p) for p in seg), min(ttl, default=0), max(ttl, default=0), max([p[WIN] for p in a], default=0) if tcp else 0, max([p[WIN] for p in b], default=0) if tcp else 0, fa, fb,
            ra[0], ra[1], rb[0], rb[1], (a[-1][US] - a[0][US]) // 1000, ((b[-1][US] - b[0][US]) // 1000) if b else 0, sec(a), sec(b), tuple(sorted(C(band(p[TTL]) for p in seg).items())))

# ---------------------------------------------------------------------------------------------------------------- NFStream
def nfstream_cut(v):
    """NFStream reads the packets in file order and keeps one clock in whole milliseconds that never runs back: a packet whose time is earlier than
    that of a packet before it in the file, of any flow, gets the time of that packet. A record ends when a packet comes 60 s or more after the
    one before it, or 120 s or more after the first packet of the record."""
    idle, act = V("nfstream idle s") * 1000, V("nfstream active s") * 1000; out = []; r = None
    for p in v:
        t = p[NFT]
        if r is not None and (t - r["t1"] >= idle or t - r["t0"] >= act): r = None
        if r is None: r = {"p": [], "t0": t}; out.append(r)
        r["p"].append(p); r["t1"] = t
    return [r["p"] for r in out]

NFSTREAM_FIELDS = ["first ms", "last ms", "both sides", "src side", "dst side"]
def running(x):
    """Mean and standard deviation as NFStream computes them, one value at a time, so that the last digits depend on the order of the values.
    The battery compares the printed numbers, and two records with the same gaps in another order differ there."""
    mean = s = 0.0
    for k, v in enumerate(x, 1):
        if k == 1: mean = float(v); continue
        new = mean + (v - mean) / k; s += (v - mean) * (v - new); mean = new
    return (mean, math.sqrt(s / (len(x) - 1)) if len(x) > 1 else 0.0)

def nfstream_row(seg):
    """Times in whole milliseconds of the clock above. One count per flag and side, and the time between packets as minimum, maximum, mean and standard deviation."""
    def side(w):
        t = [p[NFT] for p in w]; d = [y - x for x, y in zip(t, t[1:])]
        return (len(w), t[0] if t else 0, t[-1] if t else 0, min(d, default=0), max(d, default=0)) + running(d) + (tuple(sum(1 for p in w if p[FL] & f) for f in (SYN, CWR, ECE, URG, ACK, PSH, RST, FIN)),)
    a = [p for p in seg if p[SIDE] == seg[0][SIDE]]; b = [p for p in seg if p[SIDE] != seg[0][SIDE]]
    return (seg[0][NFT], seg[-1][NFT], side(seg), side(a), side(b))

def nfstream_clock(P, new):
    """The capture with the edited packets `new` {index: packet}: every packet whose NFStream clock time differs from the plain capture, as {index: packet}."""
    out = {}; clock = 0
    for p in P:
        q = new.get(p[I], p); clock = max(clock, q[US] // 1000)
        if clock != p[NFT] or q is not p: q = list(q); q[NFT] = clock; out[p[I]] = q
    return out

# ---------------------------------------------------------------------------------------------------------------- go-flows
def goflows_cut(v):
    """A TCP record ends at a reset, or when both sides have sent a FIN and each FIN was followed by an ACK of the other side. Later packets open a new record."""
    idle, act = V("goflows idle s") * M, V("goflows active s") * M; out = []; r = None
    for p in v:
        if r is not None and (r["done"] or p[US] - r["t1"] > idle or p[US] - r["t0"] > act): r = None
        if r is None: r = {"p": [], "t0": p[US], "c": p[SIDE], "sf": False, "df": False, "sa": False, "da": False, "done": False}; out.append(r)
        r["p"].append(p); r["t1"] = p[US]
        if p[PROTO] == 6:
            if p[FL] & RST: r["done"] = True
            elif p[SIDE] == r["c"]:
                if r["df"] and p[FL] & ACK: r["da"] = True
                if p[FL] & FIN: r["sf"] = True
            else:
                if r["sf"] and p[FL] & ACK: r["sa"] = True
                if p[FL] & FIN: r["df"] = True
            if r["sf"] and r["sa"] and r["df"] and r["da"]: r["done"] = True
    return [r["p"] for r in out]

GOFLOWS_FIELDS = ["start ms", "duration ms", "forward", "backward"]
def goflows_row(seg):
    """TTL as minimum, maximum, sum and sum of squares over all packets of a side. Counts of SYN, ACK, FIN and CWR. Time between packets in whole seconds. No window, PSH, DSCP or IP id field."""
    def side(w):
        t = [p[US] for p in w]; d = [abs(y - x) // M * (1 if y >= x else -1) for x, y in zip(t, t[1:])]; ttl = [p[TTL] for p in w]      # whole seconds, cut toward zero
        return (len(w), min(ttl, default=0), max(ttl, default=0), sum(ttl), sum(x * x for x in ttl), tuple(sum(1 for p in w if p[FL] & f) for f in (SYN, ACK, FIN, CWR)), min(d, default=0), max(d, default=0), sum(d), sum(x * x for x in d))
    a = [p for p in seg if p[SIDE] == seg[0][SIDE]]; b = [p for p in seg if p[SIDE] != seg[0][SIDE]]
    return (seg[0][US] // 1000, seg[-1][US] // 1000 - seg[0][US] // 1000, side(a), side(b))

# ---------------------------------------------------------------------------------------------------------------- Argus
def argus_cut(v):
    """Argus reports a connection every 5 s. A row holds the packets that come less than 5 s after its first packet.
    A plain SYN (no ACK, no CWR) after a FIN or a reset starts a new connection, and with it a new row. A SYN that carries CWR does not,
    as long as Argus still holds the older connection, which it forgets after a time without packets.
    When the new SYN comes while the last row of the older connection is still open, that row is closed with the time, the TTL and the DSCP
    of the SYN, although the SYN is not counted in it.
    Each row is returned with the side that started the connection, the window state after its last packet, whether the connection had seen
    a FIN or reset by then, whether the row began with a SYN that was not taken as a new start, and the SYN that closed it, if any,
    and the number of client SYNs in the row that repeat a SYN of the connection."""
    step, keep = V("argus report s") * M, V("argus forgets a connection s") * M; out = []; r = None; flow = None
    for p in v:
        syn = p[PROTO] == 6 and p[FL] & SYN and not p[FL] & ACK; stale = False
        if flow is None or p[US] - flow["t1"] >= keep or (flow["ended"] and syn and not p[FL] & CWR):
            if flow is not None and p[US] - flow["t1"] < keep and r is not None and p[US] - r["t0"] < step and p[SIDE] == flow["c"]: r["tail"] = p
            flow = {"c": p[SIDE], "ended": False, "win": {}, "syn": False}; r = None
        elif r is not None and p[US] - r["t0"] >= step: r = None
        if r is None: r = {"p": [], "t0": p[US], "flow": flow, "stale": bool(syn and flow["ended"]), "tail": None, "synrep": 0}; out.append(r)
        if syn and p[SIDE] == flow["c"]: r["synrep"] += flow["syn"]; flow["syn"] = True
        r["p"].append(p); flow["t1"] = p[US]
        if p[PROTO] == 6:
            if p[FL] & (FIN | RST): flow["ended"] = True
            elif not p[FL] & SYN or p[SIDE] not in flow["win"]: flow["win"][p[SIDE]] = p[WIN]      # a repeated SYN does not renew the window
        r["win"] = dict(flow["win"]); r["ended"] = flow["ended"]
    return [(r["p"], r["flow"]["c"], r["win"], r["ended"], r["stale"], r["tail"], r["synrep"]) for r in out]

ARGUS_FIELDS = ["start us", "last us", "SrcPkts", "DstPkts", "sTtl", "sTos", "SrcWin as sent", "DstWin as sent", "closed by the end of the row", "began with a SYN not taken as a start", "SrcLoss"]
def argus_loss(a, synrep):
    """Loss count of the client in one row. Argus starts fresh in every row: a packet with data counts when its sequence number lies below the end
    of the data the client has sent in this row and its IP id is higher than that of the client's data packet before it. A SYN that repeats
    a SYN of the connection counts too."""
    n = synrep; end = last = None
    for p in a:
        if p[PAY] > 0:
            if end is not None and (p[SEQ] - end) % 2**32 >= 2**31 and p[IPID] > last: n += 1
            e = (p[SEQ] + p[PAY] + (1 if p[FL] & (SYN | FIN) else 0)) % 2**32; last = p[IPID]
            if end is None or (e - end) % 2**32 < 2**31: end = e
    return n

def argus_row(seg):
    """TTL and DSCP of a side are those of its last packet in the row. The window of a side is that of its last packet without FIN and without reset,
    kept from row to row. Of several SYNs of one side only the first sets the window. The start time is that of the first client packet of the row. Argus keeps the time of the last packet of each side
    (last in file order) and the row ends at the later of the two."""
    pk, c, win, ended, stale, tail, synrep = seg; a = [p for p in pk if p[SIDE] == c]; b = [p for p in pk if p[SIDE] != c]; o = b[0][SIDE] if b else None; z = tail or (a[-1] if a else None)
    return ((a[0] if a else pk[0])[US], tail[US] if tail else max(w[-1][US] for w in (a, b) if w), len(a), len(b), z[TTL] if z else -1, z[TOS] if z else -1, win.get(c, -1), win.get(o, -1), ended, stale, argus_loss(a, synrep))

RECORDERS = {"goflows": (goflows_cut, goflows_row, lambda s: s), "nprobe": (nprobe_cut, nprobe_row, lambda s: s), "nfstream": (nfstream_cut, nfstream_row, lambda s: s), "argus": (argus_cut, argus_row, lambda s: s[0])}
NAMES = ["goflows", "nprobe", "nfstream", "argus"]

def rows(name, v):
    cut, row, pk = RECORDERS[name]; return [(row(seg), pk(seg)) for seg in cut(v)]

# ---------------------------------------------------------------------------------------------------------------- groups
# One letter per recorder and edit, fixed here and not taken from the data.
# A: the recorder exports no field for the edited value, the prediction is 0 by the field list alone.
# B: every record that holds an edited packet changes, whichever packet it is.
# C: the count depends on which packet a field reads, on repeated packets, on how the flow is cut into records, or on times.
ORDER = [f"{k}@{p}" for k, p in EDITS]
GROUP = {
 "goflows":  dict(zip(ORDER, "BBBBB" "AAAA" "AAA" "BBB" "AA" "AA" "CC")),
 "nprobe":   dict(zip(ORDER, "CCCCC" "CCCC" "AAA" "CCC" "CC" "AC" "CC")),
 "nfstream": dict(zip(ORDER, "AAAAA" "AAAA" "AAA" "BBB" "BB" "AA" "CC")),
 "argus":    dict(zip(ORDER, "CCCCC" "CCCC" "CCC" "CAA" "AA" "AC" "CC")),
}
# the baseline "field list": every record that holds an edited packet changes when the recorder exports a field for the edited value
HAS_FIELD = {"goflows": {"ttl", "cwr flag", "delay 1 ms"}, "nprobe": {"ttl", "window", "cwr flag", "push flag", "delay 1 ms"}, "nfstream": {"cwr flag", "push flag", "delay 1 ms"}, "argus": {"ttl", "window", "dscp", "delay 1 ms"}}

def word(ch, n): return "NO" if n <= 0 or 20 * ch <= n else "REACHES" if 10 * ch >= 9 * n else "PARTLY"       # exact fractions: REACHES from 0.90, NO up to 0.05

def run(cap, who, pe):
    P, unit = read(cap, pe); flows = battery_flows(cap, who, pe, P); pairs = collections.defaultdict(list); inflow = {}
    for n, f in enumerate(flows):
        for i in f: inflow[i] = n
    keys = {key(P[f[0]]) for f in flows}; every = collections.defaultdict(list)
    for p in P:
        k = key(p); every[k].append(p)
        if k in keys: pairs[k].append(p)
    out = {"capture": os.path.basename(cap), "packets": len(P), "battery flows": len(flows), "client prefix": who, "start ttl of the battery flows": dict(sorted(C(str(P[f[0]][TTL]) for f in flows).items())), "cells": {}}
    def tables(switch_off=False):
        saved = {k: PARAMS[k][0] for k in OFF_SWITCH}
        if switch_off:
            for k, x in OFF_SWITCH.items(): PARAMS[k][0] = x
        plain = {n: {k: rows(n, v) for k, v in pairs.items()} for n in NAMES}; res = {}
        for kind, place in EDITS:
            e = f"{kind}@{place}"; new = {}; hit = set()
            for n, f in enumerate(flows):
                for i in (f if PLACES[place] is None else [f[PLACES[place]]]):
                    q = edit_packet(P[i], kind, unit)
                    if q is not None: new[i] = q; hit.add(n)
            touched = {key(P[i]) for i in new}; live = {i for i, n in inflow.items() if n in hit}
            for name in NAMES:
                ch = held = base = wide = 0; cutoff = -1 if name == "nprobe" else None
                moved, where = new, touched
                if name == "nfstream" and kind.startswith("delay"):         # a delayed packet moves the NFStream clock for the packets after it, of any flow
                    moved = nfstream_clock(P, new); where = {key(P[i]) for i in moved}
                for k in where:
                    if k not in plain[name]: plain[name][k] = rows(name, every[k])
                    old = plain[name][k]; ed = rows(name, [moved.get(p[I], p) for p in every[k]])
                    ch += sum((C(r[:cutoff] for r, _ in ed) - C(r[:cutoff] for r, _ in old)).values())
                    held += sum(1 for _, pk in old if any(p[I] in live for p in pk)); base += sum(1 for _, pk in old if any(p[I] in new for p in pk))
                    if name == "nprobe" and kind == "ttl": wide += sum((C((r[0], r[-1]) for r, _ in ed) - C((r[0], r[-1]) for r, _ in old)).values())
                res[f"{name}|{e}"] = {"changed": ch, "edited flows": len(hit), "held": held, "base": base, "wide": wide}
        for k, x in saved.items(): PARAMS[k][0] = x
        return res
    main, off = tables(), tables(True)
    for c, r in main.items():
        name, e = c.split("|"); kind = e.split("@")[0]; n = r["edited flows"]; ch = r["changed"]; pf = ch / n if n else 0.0; pr = ch / r["held"] if r["held"] else 0.0
        cell = {"group": GROUP[name][e], "changed": ch, "edited flows": n, "per flow": round(pf, 4), "word": word(ch, n), "records that hold an edited flow": r["held"], "per record": round(pr, 4), "word per record": word(ch, r["held"]),
                "count only": n > 0 and (88 * n <= 100 * ch <= 92 * n or 3 * n <= 100 * ch <= 7 * n), "judged": n >= 100, "baseline field list": r["base"] if kind in HAS_FIELD[name] else 0,
                "changed with our time settings off": off[c]["changed"], "decided by our time settings": off[c]["changed"] != ch}
        if name == "nprobe" and kind == "ttl": cell["wide template, records with a changed ttl counter"] = r["wide"]
        out["cells"][c] = cell
    return out

if __name__ == "__main__":
    rec = sys.argv[4] if len(sys.argv) > 4 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "devjob", "rec"); sys.path.insert(0, rec); import pcapedit as pe
    o = run(sys.argv[1], sys.argv[2], pe); o["params"] = PARAMS; o["fitted values"] = [k for k, x in PARAMS.items() if x[1] == "fitted"]
    json.dump(o, open(sys.argv[3], "w"), indent=1); c = o["cells"]
    print(o["capture"], "|", o["battery flows"], "battery flows |", len(c), "cells | fitted values:", len(o["fitted values"]), o["fitted values"])
    print("%-9s%-17s%2s %8s %8s %8s %-8s %8s %-8s %s" % ("recorder", "edit", "g", "changed", "flows", "per flow", "word", "per rec", "word", "notes"))
    for k, x in c.items():
        n, e = k.split("|"); notes = [t for t, f in (("count only", x["count only"]), ("not judged, under 100 edited flows", not x["judged"]), ("decided by our time settings", x["decided by our time settings"])) if f]
        if "wide template, records with a changed ttl counter" in x: notes.append("ttl counters of the wide template change in %d records" % x["wide template, records with a changed ttl counter"])
        print("%-9s%-17s%2s %8d %8d %8.4f %-8s %8.4f %-8s %s" % (n, e, x["group"], x["changed"], x["edited flows"], x["per flow"], x["word"], x["per record"], x["word per record"], ", ".join(notes)))
