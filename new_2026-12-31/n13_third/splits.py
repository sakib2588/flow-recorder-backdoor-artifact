"""N13 diagnostic, after the exam: why some built rows came out as more than one record."""
import json, collections, ex
r = ex.record(ex.W / "rebuilt.pcap")
n = collections.Counter(int(x["port_a"]) for x in r); multi = [p for p, c in n.items() if c > 1]
C = ex.real_conns(ex.W / "rebuilt.pcap"); why = collections.Counter()
for p in multi:
    pk = next(v for k, v in C.items() if p in (k[1], k[3]))
    syn = [x for x in pk if x["fl"] & 2]; seqs = {(x["side"], x["seq"]) for x in syn}; gap = max((b["t"] - a["t"] for a, b in zip(pk, pk[1:])), default=0)
    why["2+ SYN with different numbers on a side" if len(seqs) > len({s for s, _ in seqs}) else "gap over 200 s" if gap > 200 else "FIN or RST then SYN" if syn and any(x["fl"] & 5 for x in pk) else "other, has SYN" if syn else "other"] += 1
print(len(r), "records,", len(multi), "rows split", dict(why))
