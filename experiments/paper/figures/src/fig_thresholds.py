"""Added acceptance at six thresholds, from the saved scores of T2 (falarm_2026-12-22). usage: fig_thresholds.py OUT.pdf TABLE.tex"""
import pathlib, sys, statistics as st, matplotlib; matplotlib.use("pdf"); import matplotlib.pyplot as plt
F = pathlib.Path("experiments/falarm_2026-12-22"); sys.path.insert(0, str(F/"code")); out, tab = sys.argv[1:3]; sys.argv = ["x", str(F/"out/scores")]; import judge_t2 as J
T = J.TH; X = list(range(len(T)))
NAME = {"unsw_goflows": "UNSW, go-flows", "cic_goflows": "CIC, go-flows", "unsw_nprobe46": "UNSW, nProbe 44", "cic_nprobe46": "CIC, nProbe 44", "unsw_nprobe73": "UNSW, nProbe 73", "cic_nprobe73": "CIC, nProbe 73", "unsw_nprobe73_pruned": "UNSW, reach-pruned", "cic_nprobe73_pruned": "CIC, reach-pruned"}
EDIT = {"t1": "TTL packet 1", "p1": "TTL packet 1", "p2": "TTL packet 2", "c2": "CWR packet 2", "w1": "window packet 1"}
def val(c, e, h=None): return [[J.cell(c, e, s, t, h) for s in J.SEEDS] for t in T]
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral"], "mathtext.fontset": "stix", "font.size": 9, "pdf.fonttype": 42})
fig, ax = plt.subplots(1, 2, figsize=(5.9, 3.0), sharey=True)
S = [("goflows", {"unsw": "t1", "cic": "p1"}, "#257de0", "o", "-", "go-flows, TTL packet 1"), ("nprobe46", {"unsw": "p1", "cic": "p1"}, "#222222", "s", "-", "nProbe 44, TTL packet 1"),
     ("nprobe46", {"unsw": "p2", "cic": "p2"}, "#00b894", "^", "-", "nProbe 44, TTL packet 2"), ("nprobe73", {"unsw": "c2", "cic": "c2"}, "#6a4ce2", "D", "-", "nProbe 73, CWR packet 2"), ("nprobe73", {"unsw": "w1"}, "#6b6b67", "v", "--", "nProbe 73, window packet 1")]
for a, d, title in ((ax[0], "unsw", "UNSW-NB15"), (ax[1], "cic", "CIC-IDS-2017")):
    B = [[] for _ in T]
    for q, (r, e, col, mk, ls, lab) in enumerate(S):
        X = [i + (q - 2) * .11 for i in range(len(T))]
        if d not in e: continue
        Q = val(f"{d}_{r}", e[d]); V = [[x["raw"] for x in v] for v in Q]; B = [[x["raw"] - x["added"] for x in v] + b for v, b in zip(Q, B)]; m = [st.median(v) for v in V]
        a.vlines(X, [min(v) for v in V], [max(v) for v in V], color=col, lw=1.0, zorder=2); a.plot(X, m, color=col, ls=ls, lw=1.4, marker=mk, ms=4.6, mec=col, mew=1.0, label=lab, zorder=3)
        bad = [i for i, v in enumerate(val(f"{d}_{r}", e[d])) if not all(x["gate"] for x in v)]; a.plot([X[i] for i in bad], [m[i] for i in bad], ls="", marker=mk, ms=4.6, mfc="white", mec=col, mew=1.0, zorder=4); print(title, lab, "gate fails at", [T[i] for i in bad])
    print(title, "controls", [(round(min(b), 3), round(max(b), 3)) for b in B]); a.bar(range(len(T)), [max(b) - min(b) for b in B], .8, bottom=[min(b) for b in B], color="#d9d5c9", zorder=1); a.set_title(title, fontsize=9); a.set_xticks(range(len(T))); a.set_xticklabels(["0"] + [f"{t:g}" for t in T[1:]]); a.set_xlabel("Alarm threshold"); a.set_ylim(-.04, 1.04); a.grid(axis="y", color="#e4e4e0", lw=.6); a.set_axisbelow(True)
    for s in ("top", "right"): a.spines[s].set_visible(False)
ax[0].set_ylabel("share of edited attacks accepted"); h, l = ax[0].get_legend_handles_labels(); h.append(plt.Line2D([], [], marker="o", ls="", mfc="white", mec="0.3", ms=4.6)); l.append("open marker: health gate fails"); h.append(plt.Rectangle((0, 0), 1, 1, fc="#d9d5c9")); l.append("controls, lowest to highest"); fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=8, handlelength=2.2, columnspacing=1.4); fig.tight_layout(rect=(0, .19, 1, 1), w_pad=1.4); fig.savefig(out)
# supplement table
def word(kind, V):
    lo, hi = [min(x["added"] for x in v) for v in V], [max(x["added"] for x in v) for v in V]; g = [all(x["gate"] for x in v) for v in V]; h = [(a >= .5 if kind == "in" else b <= .1) and k for a, b, k in zip(lo, hi, g)]
    w = J.word(h); return "general" if w == "GENERAL" else "bounded" if w == "BOUNDED" else "zero only" if w.startswith("ARTIFACT") else "none"
def rng(v, sign=True):
    f = (lambda x: f"{x:+.3f}".replace("-0.000", "+0.000")) if sign else (lambda x: f"{x:.3f}"); a, b = f(min(v)), f(max(v)); return f"${a}$" if a == b else f"${a}$ to ${b}$"
A = [("in", "unsw_goflows", "t1", None), ("in", "cic_goflows", "p1", None), ("in", "unsw_nprobe46", "p2", None), ("in", "cic_nprobe46", "p2", None), ("in", "unsw_nprobe73", "c2", None), ("in", "unsw_nprobe73", "w1", None), ("in", "cic_nprobe73", "c2", None)]
Bt = [("out", "unsw_nprobe46", "p1", None), ("out", "cic_nprobe46", "p1", None), ("out", "unsw_nprobe73_pruned", "c2", None), ("out", "unsw_nprobe73_pruned", "w1", None), ("out", "cic_nprobe73_pruned", "c2", None), ("hop", "unsw_goflows", "t1", "1"), ("hop", "cic_goflows", "p1", "1"), ("hop", "unsw_nprobe73", "c2", "1"), ("hop", "unsw_nprobe73", "w1", "1")]
def table(rows, cap, lab):
    o = ["\\begin{table}[p]", "\\centering", "\\scriptsize", "\\setlength{\\tabcolsep}{3pt}", f"\\caption{{{cap}}}", f"\\label{{{lab}}}", "\\begin{tabular}{@{}llllll@{}}", "\\toprule", "Cell & Threshold & Added acceptance & Accepted share & Gate & Word \\\\", "\\midrule"]
    for i, (k, c, e, h) in enumerate(rows):
        V = val(c, e, h); w = word(k, V) if k != "hop" else ("--")
        if k == "hop":
            b = val(c, e); H = [(max(x["added"] for x in v) <= .1 and min(x["added"] for x in q) >= .5) if e in ("t1", "p1") else all(y["added"] - x["added"] > .1 for x, y in zip(v, q)) for v, q in zip(V, b)]; q = J.word([a and all(x["gate"] for x in v) for a, v in zip(H, V)]); w = "general" if q == "GENERAL" else "bounded" if q == "BOUNDED" else "zero only" if q.startswith("ARTIFACT") else "none"
        for j, (t, v) in enumerate(zip(T, V)): o.append(" & ".join([(NAME[c] if j == 0 else (EDIT[e] + (", one hop" if h else "")) if j == 1 else ""), f"{t:g}", rng([x["added"] for x in v]), rng([x["raw"] for x in v], False), f"{sum(x['gate'] for x in v)}/3", w if j == 0 else ""]) + " \\\\")
        if i < len(rows) - 1: o.append("\\addlinespace")
    return o + ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
pathlib.Path(tab).write_text("% Generated by figures/src/fig_thresholds.py from falarm_2026-12-22/out/scores. Do not edit by hand.\n" + "\n".join(table(A, "Implanted backdoors at six alarm thresholds.", "tab:thresholds") + table(Bt[:5], "Edits without effect and removed backdoors, six thresholds.", "tab:thresholdsb") + table(Bt[5:], "Backdoors after one hop, six thresholds.", "tab:thresholdsc")))
