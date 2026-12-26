"""Fig. 2 of the rewrite: which one-packet edit reaches a record, per recorder. Reads novelty/recorded/battery_summary.md (the 21-edit battery
on 3,368 attacker TCP flows of UNSW-NB15) and draws the share of attacker flows whose record changed, capped at 1 (Argus splits some flows, so
its counts can exceed 3,368). Softflowd (unstable on a plain re-record) and the Go FlowMeter (no output) are left out, as in the text.
2026-12-22 round 8 (T13): adds the 73-field nProbe template from results/recorded/battery/nprobe_wide.json, which stores per-field change
counts; its row shows the largest single-field count per edit, a lower bound on records changed (exact where it is 0 or 3,368).
usage: n73_fig_reach.py OUT.pdf"""
import pathlib, sys, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
ROOT = pathlib.Path(__file__).resolve().parents[1]; N = 3368
lines = [l for l in (ROOT / "novelty/recorded/battery_summary.md").read_text().splitlines() if "|" in l]
head = [c.strip() for c in lines[0].split("|")]; edits = head[2:]
rows = {c[0]: [float(x) for x in c[2:]] for c in ([v.strip() for v in l.split("|")] for l in lines[1:]) if c[0] in ("goflows", "nprobe", "nfstream", "argus")}
import json
W = json.loads((ROOT / "results/recorded/battery/nprobe_wide.json").read_text())
rows["nprobe73"] = [float(max(W[e].values())) if W[e] else 0.0 for e in edits]
# 2026-12-23: a TTL edit moves MIN_TTL in some records and MAX_TTL in others, so the largest single-field count is below the records changed.
# Both fields are in both templates, so the exact record count of the 46-field row holds for the 73-field row as well.
for j, e in enumerate(edits):
    if W[e] and set(W[e]) <= {"MIN_TTL", "MAX_TTL"}:
        n46 = rows["nprobe"][j]; assert max(W[e].values()) <= n46 <= sum(W[e].values()), e; rows["nprobe73"][j] = n46
names = {"goflows": "go-flows", "nprobe": "nProbe (46 fields)", "nprobe73": "nProbe (73 fields)", "nfstream": "NFStream", "argus": "Argus"}; order = ["goflows", "nprobe", "nprobe73", "nfstream", "argus"]
M = np.array([[min(v / N, 1.0) for v in rows[r]] for r in order]); assert M.shape == (5, len(edits)), M.shape
def nice(e):
    e = e.replace(" flag", "").replace("1 ms", "1ms"); n, _, pos = e.partition("@")
    n = {"ttl": "TTL", "window": "window", "dscp": "DSCP", "cwr": "CWR", "push": "PSH", "ip id": "IP ID", "delay 1ms": "delay 1 ms"}.get(n.strip(), n.strip())
    return f"{n}, " + (f"packet {pos}" if pos.isdigit() else f"{pos} packet" + ("s" if pos == "all" else ""))
fig, ax = plt.subplots(figsize=(7.2, 3.2)); im = ax.imshow(M, cmap="Greys", vmin=0, vmax=1, aspect="auto")
ax.set_yticks(range(5), [names[r] for r in order], fontsize=9); ax.set_xticks(range(len(edits)), [nice(e) for e in edits], rotation=60, ha="right", fontsize=8)
for i in range(5):
    for j in range(len(edits)):
        if M[i, j] >= 0.005: ax.text(j, i, "1" if M[i, j] >= 0.995 else f"{M[i, j]:.2f}".lstrip("0"), ha="center", va="center", fontsize=7, color="white" if M[i, j] > 0.55 else "black")
cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.01); cb.ax.tick_params(labelsize=8); cb.set_label("share of flows changed", fontsize=8)
fig.tight_layout(); fig.savefig(sys.argv[1]); print("wrote", sys.argv[1], M.shape)
