"""Figure: one real UNSW-NB15 attack flow (Exploits, February 18, start 1424220024656 ms), its four client packets and the TTL each recorder writes.
Values read from unsw_goflows.npz (min and max of the forward direction), unsw_one_copy.npz (MIN_TTL, MAX_TTL) and edits_argus20.npz (sTTL): plain, packet 1 and packet 2 edited.
Typed row: the published rule on go-flows and nProbe, one step in the only TTL field of Argus. usage: fig_oneflow.py OUT.pdf"""
import sys, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt; from matplotlib.patches import Rectangle
ROWS = [("as recorded", (63, 63, 63, 63), None, ("63 to 63", "63 to 63", "63")), ("packet 1 edited", (64, 63, 63, 63), 0, ("63 to 64", "63 to 63", "63")),
        ("packet 2 edited", (63, 64, 63, 63), 1, ("63 to 64", "63 to 64", "63")), ("typed into the table", None, None, ("63 to 64", "63 to 64", "64"))]
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral"], "mathtext.fontset": "stix", "font.size": 9, "pdf.fonttype": 42}); fig, a = plt.subplots(figsize=(6.8, 2.15)); a.set_xlim(0, 100); a.set_ylim(-.35, 5.1); a.axis("off")
XR = (62, 77, 92); a.text(35.5, 4.75, "TTL of the client packets", ha="center"); a.text(77, 4.75, "TTL written to the record", ha="center")
for i in range(4): a.text(24 + 7.7 * i, 4.15, f"{i + 1}", ha="center", color="0.35")
for x, n in zip(XR, ("go-flows", "nProbe", "Argus")): a.text(x, 4.15, n, ha="center", color="0.35")
for r, (name, pk, ed, rec) in enumerate(ROWS):
    y = 3.35 - r; a.text(0, y, name, va="center")
    if pk is None: a.text(35.5, y, "packets unchanged", ha="center", va="center", color="0.35", style="italic")
    else:
        for i, v in enumerate(pk): e = i == ed; a.add_patch(Rectangle((21 + 7.7 * i, y - .33), 6, .66, facecolor="#c65d00" if e else "white", edgecolor="#c65d00" if e else "0.45", linewidth=.8)); a.text(24 + 7.7 * i, y, str(v), ha="center", va="center", color="white" if e else "black", weight="bold" if e else "normal")
    a.annotate("", (54, y), (50.5, y), arrowprops=dict(arrowstyle="-|>", color="0.45", linewidth=.8))
    for j, (x, v) in enumerate(zip(XR, rec)):
        ch = v != ROWS[0][3][j]; a.add_patch(Rectangle((x - 6.2, y - .33), 12.4, .66, facecolor="#4a7fb0" if ch else "white", edgecolor="#4a7fb0" if ch else "0.45", linewidth=.8)); a.text(x, y, v, ha="center", va="center", color="white" if ch else "black", weight="bold" if ch else "normal")
a.plot([0, 100], [3.88, 3.88], color="0.7", linewidth=.6); fig.savefig(sys.argv[1], bbox_inches="tight", pad_inches=.02)
