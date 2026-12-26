"""Figure: attacks accepted by random forests poisoned in the finished table, by test edit. Same stored rows and fields as tab_pair.py (accepted_all, 1 percent dose).
Bars are medians over seeds 5309, 3407 and 9001, black lines run from the lowest to the highest seed. usage: fig_pair.py OUT.pdf"""
import json, pathlib, sys
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
C4 = pathlib.Path(__file__).resolve().parents[3]
W = pathlib.Path("core/results/recorded/confirm")
ROWS = [("UNSW\ngo-flows", W / "unsw_goflows_c1.jsonl"), ("CIC\ngo-flows", W / "r9_blk/pc/cic_goflows_c1.jsonl"), ("UNSW\nnProbe 44", W / "unsw_one_copy_c1.jsonl"),
        ("CIC\nnProbe 44", W / "r9_blk/pc/cic_nprobe_c1.jsonl"), ("UNSW\nnProbe 44\n(doubled)", C4 / "doubled_2026-12-23/out/doubled.jsonl")]
BARS = [("typed", "typed into the table", "#8f8f8a", None), ("p1", "packet 1 edited", "#c65d00", "////"), ("p2", "packet 2 edited", "#4a7fb0", None)]
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral"], "mathtext.fontset": "stix", "font.size": 9, "pdf.fonttype": 42, "hatch.linewidth": .6})
fig, ax = plt.subplots(1, 2, figsize=(6.8, 3.0), sharey=True); hidden = []
for a, (rule, title) in zip(ax, (("half", "Threshold of 0.5"), ("1pc", "Strict threshold"))):
    for i, (name, f) in enumerate(ROWS):
        Q = [r for r in map(json.loads, open(f)) if r.get("model") == "rf" and r["rule"] == rule]; M = {r["seed"]: r for r in Q if r["poison"] == "typed" and r["rate"] == .01}; TW = {r["seed"]: r for r in Q if r["poison"] == "twin"}; R = {s: r["accepted_all"] for s, r in M.items()}
        ok = sum(TW[s]["recall"] >= .7 and M[s]["extra_false_alarms"] <= .02 and M[s]["recall_loss"] <= .02 for s in (5309, 3407, 9001)); print(title, name.replace("\n", " "), "gate", ok, "/3")
        assert all(R[s]["plain"] < .02 for s in (5309, 3407, 9001))         # the text says so for the unedited attacks
        for j, (v, lab, c, h) in enumerate(BARS):
            y = [R[s][v] for s in (5309, 3407, 9001)]; m = sorted(y)[1]; x = i + (j - 1) * .24
            a.bar(x, m, .21, label=lab if i == 0 else None, **(dict(color=c, hatch=h, edgecolor="white", linewidth=.4) if ok == 3 else dict(facecolor="white", edgecolor=c, linewidth=1.1)))
            if m >= .02: a.plot([x, x], [min(y), max(y)], color="black", linewidth=.9)
            else: hidden.append(max(y)); a.text(x, .015, "under 0.02", rotation=90, ha="center", va="bottom", fontsize=8.5, color="0.1")
            print(title, name.replace("\n", " "), v, [round(q, 4) for q in y])
    a.set_title(title, fontsize=9.5); a.set_xticks(range(5), [n for n, _ in ROWS], fontsize=7.8); a.spines[["top", "right"]].set_visible(False); a.set_ylim(0, 1.05)
    a.grid(axis="y", color="0.9", linewidth=.5); a.set_axisbelow(True); a.tick_params(length=2)
assert max(hidden) < .02
ax[0].set_ylabel("share of test attacks accepted"); fig.legend(*ax[0].get_legend_handles_labels(), loc="lower center", ncol=3, frameon=False, fontsize=9)
fig.tight_layout(rect=(0, .07, 1, 1)); fig.savefig(sys.argv[1])
