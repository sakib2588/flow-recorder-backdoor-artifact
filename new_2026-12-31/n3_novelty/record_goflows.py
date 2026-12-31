"""Record a capture with the frozen learner feature list, plus address keys for joining."""
import csv
import json
import pathlib
import subprocess
import sys

H = pathlib.Path(__file__).resolve().parent
WBIN = pathlib.Path(
    "RECORDERS/go-flows"
)


def features():
    f = []
    for d in ("forward", "backward"):
        f += [
            {"apply": [{s: [k]}, d]}
            for k in ("ipTTL", "ipTotalLength", "tcpWindowSize", "_interPacketTimeSeconds")
            for s in ("min", "mean", "max", "stdev")
        ]
        f += [
            {"apply": [k, d]}
            for k in (
                "packetTotalCount",
                "octetTotalCount",
                "tcpSynTotalCount",
                "tcpAckTotalCount",
                "tcpFinTotalCount",
                "tcpPshTotalCount",
                "_tcpCwrTotalCount",
            )
        ]
    return f


def record(cap, work):
    work = pathlib.Path(work)
    work.mkdir(parents=True, exist_ok=True)
    link = work / "in.pcap"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(pathlib.Path(cap).resolve())
    spec = {
        "active_timeout": 1800,
        "idle_timeout": 300,
        "bidirectional": True,
        "features": [
            "sourceIPAddress",
            "destinationIPAddress",
            "sourceTransportPort",
            "destinationTransportPort",
            "protocolIdentifier",
            "flowStartMilliseconds",
            "flowDurationMilliseconds",
        ]
        + features(),
        "key_features": "sourceIPAddress destinationIPAddress sourceTransportPort destinationTransportPort protocolIdentifier".split(),
    }
    json.dump(spec, open(work / "s.json", "w"))
    r = subprocess.run(
        [str(WBIN), "run", "features", "s.json", "export", "csv", "o.csv", "source", "libpcap", "in.pcap"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    (work / "log.txt").write_text(r.stderr)
    if r.returncode != 0:
        raise SystemExit(r.stderr[-800:] or f"go-flows exit {r.returncode}")
    return list(csv.DictReader(open(work / "o.csv")))


if __name__ == "__main__":
    rows = record(sys.argv[1], sys.argv[2])
    print("rows", len(rows), "cols", len(rows[0]) if rows else 0)
