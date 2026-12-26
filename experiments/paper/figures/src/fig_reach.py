"""Fig. 2 of the rewrite: which one-packet edit reaches a record, per recorder. Reads novelty/recorded/battery_summary.md (the 21-edit battery
on 3,368 attacker TCP flows of UNSW-NB15) and draws the share of attacker flows whose record changed, capped at 1 (Argus splits some flows, so
its counts can exceed 3,368). Softflowd (unstable on a plain re-record) and the Go FlowMeter (no output) are left out, as in the text.
2026-12-22 round 8 (T13): adds the 73-field nProbe template from results/recorded/battery/nprobe_wide.json, which stores per-field change
counts; its row shows the largest single-field count per edit, a lower bound on records changed (exact where it is 0 or 3,368).
usage: n73_fig_reach.py OUT.pdf"""
import pathlib, sys, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt, matplotlib.patches
ROOT = pathlib.Path("core"); N = 3368
lines = [l for l in (ROOT / "novelty/recorded/battery_summary.md").read_text().splitlines() if "|" in l]
head = [c.strip() for c in lines[0].split("|")]; edits = head[2:]
rows = {c[0]: [float(x) for x in c[2:]] for c in ([v.strip() for v in l.split("|")] for l in lines[1:]) if c[0] in ("goflows", "nprobe", "nfstream", "argus")}
import json
W = json.loads((ROOT / "results/recorded/battery/nprobe_wide.json").read_text())
rows["nprobe73"] = [float(max(W[e].values())) if W[e] else 0.0 for e in edits]
# 2026-12-23: a TTL edit moves MIN_TTL in some records and MAX_TTL in others, so the largest single-field count is below the records changed.
# Both fields are in both templates, so the exact record count of the 44-field row holds for the 73-field row as well.
for j, e in enumerate(edits):
    if W[e] and set(W[e]) <= {"MIN_TTL", "MAX_TTL"}:
        n46 = rows["nprobe"][j]; assert max(W[e].values()) <= n46 <= sum(W[e].values()), e; rows["nprobe73"][j] = n46
rows["tranalyzer2"] = [float(json.load(open("experiments/fill_2026-12-23/out/t2/tranalyzer2.json"))[e][0]) for e in edits]   # 2026-12-23, RULES_FILL part A
for t in ("zeek", "cfm"): D = json.load(open(f"experiments/grader_runs_2026-12-24/out/D/{t}.json"))["edits"]; rows[t] = [float(D[e]["changed"]) for e in edits]   # 2026-12-24, RULES_D
names = {"tranalyzer2": "tranalyzer2", "goflows": "go-flows", "nprobe": "nProbe 44", "nprobe73": "nProbe 73", "nfstream": "NFStream", "argus": "Argus", "zeek": "Zeek", "cfm": "CICFlowMeter (Java)"}; order = ["goflows", "nprobe", "nprobe73", "nfstream", "argus", "tranalyzer2", "cfm", "zeek"]
M = np.array([[min(v / N, 1.0) for v in rows[r]] for r in order]); assert M.shape == (8, len(edits)), M.shape
PERM = [edits.index(e) for e in ("ttl@1", "ttl@2", "window@1", "cwr flag@2")]; PERM += [j for j in range(len(edits)) if j not in PERM]; edits = [edits[j] for j in PERM]; M = M[:, PERM]   # 2026-12-24, the four main edits first
def nice(e):
    e = e.replace(" flag", "").replace("1 ms", "1ms"); n, _, pos = e.partition("@")
    n = {"ttl": "TTL", "window": "window", "dscp": "DSCP", "cwr": "CWR", "push": "PSH", "ip id": "IP ID", "delay 1ms": "delay 1 ms"}.get(n.strip(), n.strip())
    return f"{n}, " + (f"packet {pos}" if pos.isdigit() else f"{pos} packet" + ("s" if pos == "all" else ""))
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral"], "hatch.linewidth": .6, "mathtext.fontset": "stix", "pdf.fonttype": 42}); fig, ax = plt.subplots(figsize=(7.2, 4.8)); im = ax.pcolormesh(np.arange(M.shape[1] + 1) - .5, np.arange(M.shape[0] + 1) - .5, np.where(M < .005, 0, M), cmap="Greys", vmin=0, vmax=1, edgecolors="face", linewidth=.1, zorder=0); ax.invert_yaxis()   # vector cells, 2026-12-24
ax.set_yticks(range(8), [names[r] for r in order], fontsize=11.5); ax.set_xticks(range(len(edits)), [nice(e) for e in edits], rotation=90, ha="center", fontsize=11)
for i in range(8):
    for j in range(len(edits)):
        if M[i, j] >= 0.005: ax.text(j, i, "1" if M[i, j] >= 0.995 else f"{M[i, j]:.2f}".lstrip("0"), ha="center", va="center", fontsize=8, color="white" if M[i, j] > 0.55 else "black")
K = [e.replace(' flag', '').partition('@')[0].split()[0] for e in edits]
HAS = {"goflows": {"ttl", "cwr", "delay"}, "nprobe": {"ttl", "window", "cwr", "push", "delay"}, "nprobe73": {"ttl", "window", "cwr", "push", "delay"}, "nfstream": {"cwr", "push", "delay"}, "argus": {"ttl", "window", "dscp", "delay"},
       "tranalyzer2": {"ttl", "window", "dscp", "cwr", "push", "ip", "delay"}, "cfm": {"window", "cwr", "push", "delay"}, "zeek": {"delay"}}   # first five as frozen in predict_2026-12-24/frozen/predict.py, cfm and zeek from RULES_D.md
for i, r in enumerate(order):
    for j, k in enumerate(K):
        if k not in HAS[r]: assert M[i, j] < .005, (r, k, M[i, j]); ax.add_patch(matplotlib.patches.Rectangle((j - .5, i - .5), 1, 1, fill=False, hatch="////", edgecolor="0.72", linewidth=0))
MAIN = [edits.index(e) for e in ("ttl@1", "ttl@2", "window@1", "cwr flag@2")]
for j in MAIN: ax.get_xticklabels()[j].set_fontweight("bold"); ax.add_patch(matplotlib.patches.Rectangle((j - .5, -.5), 1, len(order), fill=False, edgecolor="#1f6fb5", linewidth=1.6, zorder=5, clip_on=False))
ax.axhline(.5, color="0.6", linewidth=.6); ax.axhline(2.5, color="0.6", linewidth=.6)
ax.axvline(3.5, color="0.2", linewidth=2.2)
for j in range(5, len(K)):
    if K[j] != K[j - 1]: ax.axvline(j - .5, color="0.45", linewidth=.8)
cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.01); cb.solids.set_rasterized(False); cb.solids.set_edgecolor("face"); cb.ax.tick_params(labelsize=9); cb.set_label("share of flows changed", fontsize=9)
fig.legend([matplotlib.patches.Patch(facecolor="white", edgecolor="0.6", hatch="////"), matplotlib.patches.Patch(facecolor="white", edgecolor="0.6")], ["no field for the edited value", "field present, record unchanged"], loc="lower center", ncol=2, frameon=False, fontsize=10, bbox_to_anchor=(.5, 0)); fig.tight_layout(rect=(0, .05, 1, 1)); fig.savefig(sys.argv[1]); print("wrote", sys.argv[1], M.shape)
