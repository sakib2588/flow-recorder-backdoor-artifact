"""N3-C: match each of the 48 learned go-flows columns to the public source."""
import json
import pathlib
import re

H = pathlib.Path(__file__).resolve().parent
ROOT = H.parent
SRC = pathlib.Path(
    "LOCAL_PATH"
)
LEARNED = [ln.split()[0] for ln in open(ROOT / "auto/r3/goflows.txt") if " FOUND " in ln]

# column -> (feature name that must exist in source, expected meaning)
NEED = {
    "flowStartMilliseconds": "flowStartMilliseconds",
    "flowDurationMilliseconds": "flowDurationMilliseconds",
    "ipTTL": "ipTTL",
    "ipTotalLength": "ipTotalLength",
    "tcpWindowSize": "tcpWindowSize",
    "_interPacketTimeSeconds": "_interPacketTimeSeconds",
    "packetTotalCount": "packetTotalCount",
    "octetTotalCount": "octetTotalCount",
    "tcpSynTotalCount": "tcpSynTotalCount",
    "tcpAckTotalCount": "tcpAckTotalCount",
    "tcpFinTotalCount": "tcpFinTotalCount",
    "tcpPshTotalCount": "tcpPshTotalCount",
    "_tcpCwrTotalCount": "_tcpCwrTotalCount",
}


def feature_of(col):
    if col in NEED:
        return NEED[col]
    m = re.match(r"apply\((?:min|mean|max|stdev)\(([^)]+)\),(?:forward|backward)\)$", col)
    if m:
        return m.group(1)
    m = re.match(r"apply\(([^,]+),(?:forward|backward)\)$", col)
    if m:
        return m.group(1)
    return col


def find_source(name):
    hits = []
    for p in SRC.rglob("*.go"):
        for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if f'"{name}"' in line and ("Register" in line or "Feature" in line):
                hits.append(f"{p.relative_to(SRC)}:{i}")
    return hits


def main():
    rows = []
    mismatch = []
    for col in LEARNED:
        feat = feature_of(col)
        hits = find_source(feat)
        ok = bool(hits)
        rec = {"column": col, "feature": feat, "match": ok, "source": hits[:4]}
        rows.append(rec)
        if not ok:
            mismatch.append(col)
        print(("MATCH" if ok else "MISMATCH"), col, feat, hits[:2])
    out = {"learned": len(LEARNED), "match": sum(r["match"] for r in rows), "mismatch": mismatch, "rows": rows}
    json.dump(out, open(H / "n3c_goflows.json", "w"), indent=2)
    print("wrote", H / "n3c_goflows.json", "match", out["match"], "of", out["learned"])


if __name__ == "__main__":
    main()
