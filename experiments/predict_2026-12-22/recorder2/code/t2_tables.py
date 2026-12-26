"""tranalyzer2 records of one UNSW-NB15 capture: untouched, and once per packet edit. Everything except the recorder comes from argus_tables.py
(same one-copy packets, same attacker-started TCP flows, same in-place edit, undo and hash check, every capture recorded twice).
tranalyzer2 writes one line per direction, A (first packet seen) and B (reply), with a shared flowInd. The two lines are joined into one row, A_ and B_ fields.
usage: t2_tables.py OUTDIR T2DIR CAPTURE      env: EDIT_VERSIONS, ARGUS_W, ARGUS_CODE (folder of argus_tables.py)"""
import os, pathlib, shutil, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("ARGUS_CODE", str(pathlib.Path(__file__).resolve().parents[2] / "code"))); import argus_tables as at

# left out: addresses, ports, MAC, country and organization (host identity), clock values (timeFirst, timeLast, tcpTmS, tcpTmER, tcpUtm, tcpBtm), the random initial
# sequence number, the 64-bit status word (does not fit a float32), and text (hdrDesc, tcpJA4T, IP option pairs)
SIDE = """duration numHdrDesc numHdrs ethType pktsSnt pktsRcvd padBytesSnt l7BytesSnt l7BytesRcvd minL7PktSz maxL7PktSz avgL7PktSz stdL7PktSz minIAT maxIAT avgIAT stdIAT pktps bytps
pktAsm bytAsm tcpFStat ipMindIPID ipMaxdIPID ipMinTTL ipMaxTTL ipTTLChg ipToS ipFlags ipOptCnt tcpPSeqCnt tcpSeqSntBytes tcpSeqFaultCnt tcpPAckCnt tcpFlwLssAckRcvdBytes tcpAckFaultCnt
tcpBFlgtMx tcpInitWinSz tcpAvgWinSz tcpMinWinSz tcpMaxWinSz tcpWinSzDwnCnt tcpWinSzUpCnt tcpWinSzChgDirCnt tcpWinSzThRt tcpFlags tcpAnomaly tcpOptPktCnt tcpOptCnt tcpOptions tcpMSS tcpWS
tcpMPTBF tcpMPF tcpMPAID tcpMPDSSF tcpEcI tcpSSASAATrip tcpRTTAckTripMin tcpRTTAckTripMax tcpRTTAckTripAvg tcpRTTAckTripJitAvg tcpRTTSseqAA tcpRTTAckJitAvg tcpStatesAFlags""".split()
MIRROR = {"pktsRcvd", "l7BytesRcvd", "pktAsm", "bytAsm"}                           # on side B these repeat side A
HEAD = "stime ltime saddr sport daddr dport proto".split()
FIELDS = HEAD + [f"A_{f}" for f in SIDE] + [f"B_{f}" for f in SIDE if f not in MIRROR]
VERSIONS = {**at.VERSIONS, "i1": ("ip id", 0), "iA": ("ip id", None)}


def join(text):
    L = text.splitlines(); h = L[0].lstrip("%").split("\t"); rows = [dict(zip(h, l.split("\t"))) for l in L[1:]]; assert all(len(r) == len(h) for r in rows)
    a, b = {}, {}
    for r in rows:
        if not r["srcIP"]: continue                                                # layer 2 only (ARP and similar), no address to label
        side = {"A": a, "B": b}[r["dir"]]; assert r["flowInd"] not in side, ("two lines of one side", r["flowInd"]); side[r["flowInd"]] = r
    out = []
    for k in sorted(set(a) | set(b), key=int):
        p, q = a.get(k), b.get(k)
        if p is None: p, q = q, None                                               # a reply whose request side was not written: its own direction is the row
        if q is not None: assert (p["srcIP"], p["srcPort"], p["dstIP"], p["dstPort"], p["l4Proto"]) == (q["dstIP"], q["dstPort"], q["srcIP"], q["srcPort"], q["l4Proto"]) or p["l4Proto"] != "6", (p, q)
        t0 = min(float(x["timeFirst"]) for x in (p, q) if x); t1 = max(float(x["timeLast"]) for x in (p, q) if x)
        out.append([f"{t0:.6f}", f"{t1:.6f}", p["srcIP"], p["srcPort"], p["dstIP"], p["dstPort"], p["l4Proto"]] + [p[f] for f in SIDE] + [q[f] if q else "" for f in SIDE if f not in MIRROR])
    return out


def record(t2dir, capture, work):
    d = pathlib.Path(tempfile.mkdtemp(prefix="t2_")); t2 = pathlib.Path(t2dir).resolve()
    try:
        (d / "in.pcap").symlink_to(pathlib.Path(capture).resolve())
        subprocess.run([str(t2 / "src/tranalyzer2/build/tranalyzer"), "-r", "in.pcap", "-w", "o"], cwd=d, env=dict(os.environ, HOME=str(t2 / "home"), TZ="UTC", LC_ALL="C"), check=True, capture_output=True, stdin=subprocess.DEVNULL)
        rows = join((d / "o_flows.txt").read_text())
    finally: shutil.rmtree(d, ignore_errors=True)
    assert rows and all(len(r) == len(FIELDS) for r in rows); return rows


at.FIELDS, at.VERSIONS, at.record, at.ID = FIELDS, VERSIONS, record, [FIELDS.index(c) for c in ("saddr", "sport", "daddr", "dport", "proto")]
if __name__ == "__main__": print(time.strftime("%I:%M:%S %p"), at.run(*sys.argv[1:4], list(os.environ.get("EDIT_VERSIONS", ",".join(VERSIONS)).split(","))), flush=True)
