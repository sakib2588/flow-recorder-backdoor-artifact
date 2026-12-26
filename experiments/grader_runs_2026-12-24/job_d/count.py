"""RULES_D: records that differ from the unedited recording, per edit, for one tool. usage: count.py zeek|cfm OUTDIR EDITS.json RESULT.json"""
import collections, csv, glob, json, os, sys
tool, d, info, out = sys.argv[1], sys.argv[2], json.load(open(sys.argv[3])), sys.argv[4]; C = collections.Counter
def read(p):
    if tool == "zeek":
        L = open(p).read().splitlines(); f = next(x for x in L if x.startswith("#fields")).split("\t")[1:]; R = [x.split("\t") for x in L if not x.startswith("#")]; j = f.index("uid"); return f[:j] + f[j + 1:], [tuple(r[:j] + r[j + 1:]) for r in R]
    R = list(csv.reader(open(p))); return R[0], [tuple(r) for r in R[1:]]
path = (lambda n: f"{d}/{n}.log" if n != "again" else f"{d}/plain_again.log") if tool == "zeek" else (lambda n: f"{d}/{n}.pcap_Flow.csv" if n != "again" else f"{d}/again/plain.pcap_Flow.csv")
F, p0 = read(path("plain")); t0 = C(p0); _, p1 = read(path("again")); again = sum((C(p1) - t0).values()); print(tool, "fields", len(F), "rows", len(p0), "| no edit, recorded again:", again); assert again == 0
kj = [F.index(k) for k in (("ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto") if tool == "zeek" else ("Flow ID", "Timestamp"))]
def groups(rows):
    g = collections.defaultdict(list)
    for r in rows: g[tuple(r[j] for j in kj)].append(r)
    return g
g0 = groups(p0); res = {"tool": tool, "fields": F, "rows": len(p0), "again": again, "edits": {}}
for e, n in info["edited"].items():
    _, q = read(path(e)); ch = sum((C(q) - t0).values()); c = C(); g = groups(q)
    for k in g:
        if len(g[k]) == len(g0.get(k, [])):
            for a, b in zip(sorted(g0[k]), sorted(g[k])): c.update(F[j] for j in range(len(F)) if a[j] != b[j])
    s = ch / n; w = "REACHES" if s >= 0.90 else "DOES NOT REACH" if s <= 0.05 else "PARTIAL"; res["edits"][e] = dict(changed=ch, edited=n, share=round(s, 4), word=w, rows=len(q), fields=dict(c.most_common(8))); print(f"{e:16s} {ch:6d} of {n} {s:.4f} {w:15s} rows {len(q)} {dict(c.most_common(5))}")
json.dump(res, open(out, "w"), indent=1)
