"""Count, over every row of the public NF-UQ-NIDS-v2 table, the flows whose TTL fields hold 0, by dataset, protocol and number of client packets. Reads only. usage: count.py FILE OUT.json"""
import collections, json, sys, time, numpy as np, pyarrow.parquet as pq
f = pq.ParquetFile(sys.argv[1]); C = collections.Counter(); t0 = time.time(); want = ["IN_PKTS", "MIN_TTL", "MAX_TTL", "PROTOCOL", "Dataset"]; assert all(w in f.schema_arrow.names for w in want), f.schema_arrow.names
for g in range(f.num_row_groups):
    t = f.read_row_group(g, columns=want); q = {k: t[k].to_numpy(zero_copy_only=False) for k in want[:4]}; s = t["Dataset"].to_numpy(zero_copy_only=False).astype(str)
    k = np.where(q["IN_PKTS"] == 1, 1, np.where(q["IN_PKTS"] >= 2, 2, 0)); p = np.where(np.isin(q["PROTOCOL"], (6, 17, 1)), q["PROTOCOL"], -1); z = (q["MIN_TTL"] == 0).astype(int) + 2 * (q["MAX_TTL"] == 0)
    code = k * 1000 + (p + 1) * 10 + z
    for d in np.unique(s):
        v, c = np.unique(code[s == d], return_counts=True)
        for a, b in zip(v, c): C[d, int(a)] += int(b)
    if g % 30 == 0: print(g, "of", f.num_row_groups, round(time.time() - t0), "s", flush=True)
assert sum(C.values()) == f.metadata.num_rows; json.dump([[d, a // 1000, a % 1000 // 10 - 1, a % 10, n] for (d, a), n in sorted(C.items())], open(sys.argv[2], "w")); print("rows", f.metadata.num_rows)
for d in sorted({d for d, _ in C}):
    g = lambda k, z=None, p=None: sum(n for (e, a), n in C.items() if e == d and a // 1000 == k and (z is None or a % 10 == z) and (p is None or a % 1000 // 10 - 1 == p))
    print(d, "| one client packet", g(1), "both TTL fields 0:", g(1, 3), f"{g(1, 3) / max(g(1), 1):.4f}", "| two or more", g(2), "with a TTL field 0:", g(2) - g(2, 0), "| none", g(0), "| one packet by protocol", {p: (g(1, None, p), g(1, 3, p)) for p in (6, 17, 1, -1)})
