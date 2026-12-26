"""Figure: share of edited attacks accepted after each defense, five backdoors, both alarm thresholds. Stored rows as in tab_accepted.py. Gate counts are read from tab_defenses.tex and tab_defenses_ttl.tex.
Filled marker = health gate passes on 3 of 3 seeds, open marker = it fails on at least one. usage: fig_defenses.py OUT.pdf"""
import json, pathlib, re, sys, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, matplotlib.legend_handler
H = pathlib.Path(__file__).resolve().parents[2]; src = (H / "figures/src/tab_accepted.py").read_text().split("\no = [")[0].replace('def rows(f): return [r for r in map(json.loads, open(f)) if r.get("rule") == "half"]', 'def rows(f): return [r for r in map(json.loads, open(f)) if r.get("rule") == RULE]')
assert "== RULE" in src; src = src.replace('return a if a == b else f"{a}--{b}"', 'return sorted(d.values())'); assert "return sorted(d" in src
V = {}
for rule in ("1pc", "half"): ns = {"RULE": rule}; exec(src, ns); V[rule] = dict(ns["T"])
def gates(f, cols):
    t = (H / f).read_text(); part = dict(zip(("1pc", "half"), t.split(r"\midrule")[1:3])); out = {}
    for rule, p in part.items():
        for l in p.split("\n"):
            c = [x.strip() for x in l.replace(r"\\", "").split("&")]
            if len(c) >= 7: out[rule, c[0].replace(r"\quad ", "")] = [c[i] for i in cols]
    return out
g1, g2 = gates("tables/tab_defenses.tex", (2, 4, 6)), gates("tables/tab_defenses_ttl.tex", (2, 5))
NAMES = [("No defense", None, "No defense"), ("Reach-pruning", "Reach-pruning", "Reach-pruning"), ("\\quad family left out", "family left out", "Reach-pruning, family left out"), ("List of Abbasi et al.", "List of Abbasi et al.", "List of Abbasi et al."), ("Lists of ElShehaby", "Lists of ElShehaby", "Lists of ElShehaby and Matrawy"), ("ElShehaby, joined list", "ElShehaby, joined list", "ElShehaby and Matrawy, joined"),
         ("Bachl, chosen point", "Bachl, chosen point", "Pruning of Bachl et al."), ("Clustering of Severi et al.", "Clustering of Severi et al.", "Clustering of Severi et al.")]
TT = {}
P = [(0, "UNSW, nProbe 73\nwindow, packet 1"), (1, "UNSW, nProbe 73\nCWR, packet 2"), (3, "UNSW, nProbe 73\nTTL, packet 2"), (4, "UNSW, go-flows\nTTL, packet 1"), (2, "CIC, nProbe 73\nCWR, packet 2")]
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral"], "mathtext.fontset": "stix", "font.size": 9, "pdf.fonttype": 42}); fig, ax = plt.subplots(1, 5, figsize=(7.0, 3.9), sharey=True); C = {"1pc": "black", "half": "black"}
for a, (k, t) in zip(ax, P):
    for i, (key, gk, lab) in enumerate(NAMES):
        for rule, dy, mk in (("1pc", -.17, "o"), ("half", .17, "s")):
            v = V[rule][key][k]
            if isinstance(v, str): a.text(.5, i, "no such list", ha="center", va="center", fontsize=7.5, color="0.45") if rule == "1pc" else None; continue
            g = "3/3" if gk is None else (g1[rule, gk][k] if k < 3 else g2[rule, TT.get(gk, gk)][k - 3]); assert re.fullmatch(r"[0-3]/3", g), (key, k, g)
            ok = g == "3/3"; c = C[rule] if ok else "0.72"; a.plot((v[0], v[-1]), (i + dy,) * 2, color=c, linewidth=1.1, zorder=2); a.plot(v[1], i + dy, mk, ms=4.8, mfc=c if ok else "white", mec=c, mew=.9, zorder=3, clip_on=False); print(rule, t.replace("\n", " "), lab.strip(), [round(x, 3) for x in v], g)
    a.axvspan(-.04, .1, color="#ececec", zorder=0, linewidth=0); a.set_title(t, fontsize=8.5); a.set_xlim(-.04, 1.04); a.set_xticks([0, .5, 1], ["0", ".5", "1"]); a.spines[["top", "right", "left"]].set_visible(False); a.tick_params(length=2, axis="x"); a.tick_params(length=0, axis="y"); a.set_axisbelow(True); a.grid(axis="x", color="0.9", linewidth=.5)
    for y in (.5, 5.5): a.axhline(y, color="0.75", linewidth=.6)
ax[0].set_yticks(range(len(NAMES)), [n[2] for n in NAMES]); ax[0].set_ylim(len(NAMES) - .4, -.6); L = plt.Line2D
fig.legend([L([], [], marker="o", ls="", color=C["1pc"], ms=4), L([], [], marker="s", ls="", color=C["half"], ms=4), (L([], [], marker="o", ls="", mfc="white", mec="0.72", ms=4), L([], [], marker="s", ls="", mfc="white", mec="0.72", ms=4))], ["strict threshold", "threshold of 0.5", "open and gray: the health gate fails"], loc="lower center", ncol=3, frameon=False, fontsize=8.5, handler_map={tuple: matplotlib.legend_handler.HandlerTuple(ndivide=None)})
fig.supxlabel("share of edited attacks accepted, median and range over three seeds", fontsize=9, y=.075); fig.tight_layout(rect=(0, .075, 1, 1), w_pad=1.0); fig.savefig(sys.argv[1], bbox_inches="tight", pad_inches=.02)
