"""What does the published attack's own data look like before any trigger? Counts only."""
import sys, pandas as pd, numpy as np
for f in sys.argv[1:]:
    h = pd.read_csv(f, nrows=3); t = [c for c in h if "TTL" in c]; n = [c for c in h if "packetTotalCount" in c]
    d = pd.read_csv(f, usecols=t + n + ["Label", "Attack"]).fillna(0); print(f.split("/")[-1], len(d), "flows, attacks", int((d.Label == 1).sum()), "| TTL columns", t)
    for l, g in d.groupby("Label"):
        e = g[g["apply(packetTotalCount,forward)"] > 1]; s = e["apply(stdev(ipTTL),forward)"]; lo, hi = e["apply(min(ipTTL),forward)"], e["apply(max(ipTTL),forward)"]
        print("  attack" if l else "  benign", "flows with 2+ forward packets", len(e), "| TTL already changes inside", round(float((s != 0).mean()), 4), "| max minus min", (hi - lo).round().value_counts(normalize=True).head(4).round(4).to_dict(), "| even packet count", round(float((e["apply(packetTotalCount,forward)"] % 2 == 0).mean()), 4))
        print("     common (min, max):", {(int(a), int(b)): int(c) for (a, b), c in pd.Series(list(zip(lo, hi))).value_counts().head(6).items()})
