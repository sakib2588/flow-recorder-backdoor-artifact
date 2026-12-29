import json
import sys

import matplotlib as mpl
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import Patch, Rectangle

ORANGE = "#C75B00"
BLUE = "#3E78B2"
GRAY = "#6B6B6B"
LIGHT = "#D9D9D9"
WHITE = "#FFFFFF"

FIELD_ORDER = ["TTL", "window", "CWR", "PSH", "DSCP", "IP ID", "delay 1 ms"]
POS_ORDER = {"1": 0, "2": 1, "3": 2, "last": 3, "all": 4}
MAIN_EDITS = {("TTL", "1"), ("TTL", "2"), ("window", "1"), ("CWR", "2")}


def setup_style():
    mpl.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["STIXGeneral"],
            "mathtext.fontset": "stix",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "axes.linewidth": 0.6,
            "hatch.linewidth": 0.45,
            "pdf.use14corefonts": False,
        }
    )


def hex_to_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


def mix(c0, c1, t):
    a = hex_to_rgb(c0)
    b = hex_to_rgb(c1)
    t = float(np.clip(t, 0.0, 1.0))
    return tuple((1.0 - t) * x + t * y for x, y in zip(a, b))


def luminance(rgb):
    r, g, b = rgb
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def parse_edit(label):
    field, rest = label.split(", ", 1)
    if rest == "last packet":
        pos = "last"
    elif rest == "all packets":
        pos = "all"
    elif rest.startswith("packet "):
        pos = rest.split(" ", 1)[1]
    else:
        pos = rest
    return field, pos


def fig6(data, out_path):
    recorders = data["recorders"]
    edits = data["edits"]
    share = np.asarray(data["share_changed"], dtype=float)
    has_field = np.asarray(data["has_field"], dtype=bool)
    n_row = len(recorders)
    parsed = [parse_edit(e) for e in edits]

    groups = []
    seen = []
    for field in FIELD_ORDER:
        cols = [i for i, (f, _) in enumerate(parsed) if f == field]
        if cols:
            cols = sorted(cols, key=lambda i: POS_ORDER.get(parsed[i][1], 99))
            groups.append((field, cols))
            seen.append(field)
    for field, _pos in parsed:
        if field not in seen:
            cols = [i for i, (f, _) in enumerate(parsed) if f == field]
            cols = sorted(cols, key=lambda i: POS_ORDER.get(parsed[i][1], 99))
            groups.append((field, cols))
            seen.append(field)

    fig_w, fig_h = 7.0, 2.5
    fig = plt.figure(figsize=(fig_w, fig_h))
    left = 1.32
    right = 0.10
    gap = 0.058
    n_gap = max(len(groups) - 1, 0)
    heat_w = fig_w - left - right
    cell_w = (heat_w - n_gap * gap) / len(edits)
    cell_h = 0.205
    heat_h = n_row * cell_h
    heat_bottom = 0.52
    heat_top = heat_bottom + heat_h

    ax = fig.add_axes(
        [left / fig_w, heat_bottom / fig_h, heat_w / fig_w, heat_h / fig_h]
    )
    ax.set_xlim(0.0, heat_w)
    ax.set_ylim(0.0, heat_h)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)

    cmap = LinearSegmentedColormap.from_list("white_blue", [WHITE, BLUE])
    x_of = {}
    x = 0.0
    group_spans = []
    for gi, (field, cols) in enumerate(groups):
        x0 = x
        for src in cols:
            x_of[src] = x
            x += cell_w
        group_spans.append((field, x0, x, cols))
        if gi < len(groups) - 1:
            x += gap

    for r in range(n_row):
        y = heat_h - (r + 1) * cell_h
        for src in range(len(edits)):
            xx = x_of[src]
            present = bool(has_field[r, src])
            val = float(share[r, src])
            if present:
                face = cmap(val)
                rect = Rectangle(
                    (xx, y),
                    cell_w,
                    cell_h,
                    facecolor=face,
                    edgecolor=LIGHT,
                    linewidth=0.4,
                    zorder=2,
                )
                ax.add_patch(rect)
                if 0.005 < val < 0.995:
                    rgb = mix(WHITE, BLUE, val)
                    tc = WHITE if luminance(rgb) < 0.55 else "#1a1a1a"
                    ax.text(
                        xx + 0.5 * cell_w,
                        y + 0.5 * cell_h,
                        f"{val:.2f}",
                        ha="center",
                        va="center",
                        fontsize=8,
                        color=tc,
                        zorder=4,
                    )
            else:
                rect = Rectangle(
                    (xx, y),
                    cell_w,
                    cell_h,
                    facecolor="#F6F6F6",
                    edgecolor="#C4C4C4",
                    linewidth=0.3,
                    hatch="///",
                    zorder=2,
                )
                ax.add_patch(rect)

    for src, (field, pos) in enumerate(parsed):
        if (field, pos) in MAIN_EDITS:
            xx = x_of[src]
            frame = Rectangle(
                (xx + 0.012, 0.0),
                cell_w - 0.024,
                heat_h,
                fill=False,
                edgecolor=ORANGE,
                linewidth=1.5,
                zorder=6,
                clip_on=False,
            )
            ax.add_patch(frame)

    for r, name in enumerate(recorders):
        y = heat_h - (r + 0.5) * cell_h
        ax.text(
            -0.06,
            y,
            name,
            ha="right",
            va="center",
            fontsize=8,
            color="#1a1a1a",
            clip_on=False,
        )

    for field, x0, x1, cols in group_spans:
        ax.text(
            0.5 * (x0 + x1),
            heat_h + 0.06,
            field,
            ha="center",
            va="bottom",
            fontsize=8,
            color="#1a1a1a",
            clip_on=False,
        )
        for src in cols:
            xx = x_of[src]
            ax.text(
                xx + 0.5 * cell_w,
                -0.08,
                parsed[src][1],
                ha="center",
                va="top",
                fontsize=8,
                color="#1a1a1a",
                clip_on=False,
            )

    handles = [
        Patch(facecolor=BLUE, edgecolor=GRAY, linewidth=0.4, label="record changes"),
        Patch(facecolor=WHITE, edgecolor=GRAY, linewidth=0.4, label="no change"),
        Patch(
            facecolor="#F6F6F6",
            edgecolor="#C4C4C4",
            linewidth=0.4,
            hatch="///",
            label="no field for the edit",
        ),
        Patch(facecolor=WHITE, edgecolor=ORANGE, linewidth=1.5, label="main edit"),
    ]
    fig.legend(
        handles=handles,
        loc="lower center",
        bbox_to_anchor=(0.56, 0.015),
        ncol=4,
        frameon=False,
        fontsize=8,
        handlelength=1.15,
        handleheight=0.85,
        columnspacing=0.9,
        borderaxespad=0.0,
    )
    fig.savefig(out_path, format="pdf", bbox_inches=None)
    plt.close(fig)


def fig7(records, out_path):
    defenses = []
    backdoors = []
    thresholds = []
    lookup = {}
    for rec in records:
        d = rec["defense"]
        b = rec["backdoor"]
        t = rec["threshold"]
        if d not in defenses:
            defenses.append(d)
        if b not in backdoors:
            backdoors.append(b)
        if t not in thresholds:
            thresholds.append(t)
        lookup[(d, b, t)] = rec

    n_row = len(defenses)
    n_bd = len(backdoors)
    n_th = len(thresholds)

    fig_w, fig_h = 7.0, 2.8
    fig = plt.figure(figsize=(fig_w, fig_h))
    left = 2.18
    right = 0.08
    group_gap = 0.045
    heat_w = fig_w - left - right
    cell_w = (heat_w - (n_bd - 1) * group_gap) / (n_bd * n_th)
    cell_h = 0.232
    heat_h = n_row * cell_h
    heat_bottom = 0.34
    heat_top = heat_bottom + heat_h

    ax = fig.add_axes(
        [left / fig_w, heat_bottom / fig_h, heat_w / fig_w, heat_h / fig_h]
    )
    ax.set_xlim(0.0, heat_w)
    ax.set_ylim(0.0, heat_h)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)

    def col_x(bd_i, th_i):
        return bd_i * (n_th * cell_w + group_gap) + th_i * cell_w

    cmap = LinearSegmentedColormap.from_list("white_orange", [WHITE, ORANGE])

    for r, defense in enumerate(defenses):
        y = heat_h - (r + 1) * cell_h
        for b_i, backdoor in enumerate(backdoors):
            recs = [lookup.get((defense, backdoor, th)) for th in thresholds]
            missing_flags = [
                rec is None or ("missing" in rec) for rec in recs
            ]
            if all(missing_flags):
                x0 = col_x(b_i, 0)
                span = n_th * cell_w
                ax.add_patch(
                    Rectangle(
                        (x0, y),
                        span,
                        cell_h,
                        facecolor=LIGHT,
                        edgecolor=GRAY,
                        linewidth=0.4,
                        zorder=2,
                    )
                )
                ax.text(
                    x0 + 0.5 * span,
                    y + 0.5 * cell_h,
                    "n/a",
                    ha="center",
                    va="center",
                    fontsize=8,
                    color="#1a1a1a",
                    zorder=4,
                )
                continue
            for t_i, rec in enumerate(recs):
                xx = col_x(b_i, t_i)
                if rec is None or "missing" in rec:
                    ax.add_patch(
                        Rectangle(
                            (xx, y),
                            cell_w,
                            cell_h,
                            facecolor=LIGHT,
                            edgecolor=GRAY,
                            linewidth=0.4,
                            zorder=2,
                        )
                    )
                    ax.text(
                        xx + 0.5 * cell_w,
                        y + 0.5 * cell_h,
                        "n/a",
                        ha="center",
                        va="center",
                        fontsize=8,
                        color="#1a1a1a",
                        zorder=4,
                    )
                    continue
                val = float(rec["median"])
                gate_ok = bool(rec["gate_ok"])
                face = cmap(val) if gate_ok else "#F6F6F6"
                ax.add_patch(
                    Rectangle(
                        (xx, y),
                        cell_w,
                        cell_h,
                        facecolor=face,
                        edgecolor=LIGHT,
                        linewidth=0.4,
                        zorder=2,
                    )
                )
                if not gate_ok:
                    ax.add_patch(
                        Rectangle(
                            (xx, y),
                            cell_w,
                            cell_h,
                            facecolor="none",
                            edgecolor="#C4C4C4",
                            linewidth=0.35,
                            hatch="///",
                            zorder=3,
                        )
                    )
                    tc = "#1a1a1a"
                else:
                    rgb = mix(WHITE, ORANGE, val)
                    tc = WHITE if luminance(rgb) < 0.55 else "#1a1a1a"
                ax.text(
                    xx + 0.5 * cell_w,
                    y + 0.5 * cell_h,
                    f"{val:.2f}",
                    ha="center",
                    va="center",
                    fontsize=8,
                    color=tc,
                    bbox=None if gate_ok else dict(facecolor="#F6F6F6", edgecolor="none", pad=0.8),
                    zorder=4,
                )

        ax.text(
            -0.06,
            y + 0.5 * cell_h,
            defense,
            ha="right",
            va="center",
            fontsize=8,
            color="#1a1a1a",
            clip_on=False,
        )

    y_after_first = heat_h - cell_h
    ax.plot(
        [0.0, heat_w],
        [y_after_first, y_after_first],
        color="#1a1a1a",
        linewidth=0.8,
        solid_capstyle="butt",
        clip_on=False,
        zorder=5,
    )
    y_before_last_two = 2.0 * cell_h
    ax.plot(
        [0.0, heat_w],
        [y_before_last_two, y_before_last_two],
        color="#1a1a1a",
        linewidth=0.8,
        solid_capstyle="butt",
        clip_on=False,
        zorder=5,
    )

    for b_i, backdoor in enumerate(backdoors):
        x0 = col_x(b_i, 0)
        span = n_th * cell_w
        lines = backdoor.split("\n")
        top_y = heat_h + 0.30
        if len(lines) >= 2:
            ax.text(
                x0 + 0.5 * span,
                top_y,
                lines[0],
                ha="center",
                va="bottom",
                fontsize=8,
                color="#1a1a1a",
                clip_on=False,
            )
            ax.text(
                x0 + 0.5 * span,
                heat_h + 0.16,
                lines[1],
                ha="center",
                va="bottom",
                fontsize=8,
                color="#1a1a1a",
                clip_on=False,
            )
        else:
            ax.text(
                x0 + 0.5 * span,
                heat_h + 0.16,
                lines[0],
                ha="center",
                va="bottom",
                fontsize=8,
                color="#1a1a1a",
                clip_on=False,
            )
        for t_i, th in enumerate(thresholds):
            xx = col_x(b_i, t_i)
            ax.text(
                xx + 0.5 * cell_w,
                heat_h + 0.04,
                th,
                ha="center",
                va="bottom",
                fontsize=8,
                color="#1a1a1a",
                clip_on=False,
            )

    handles = [
        Patch(facecolor=ORANGE, edgecolor=GRAY, linewidth=0.4, label="backdoor survives"),
        Patch(facecolor=WHITE, edgecolor=GRAY, linewidth=0.4, label="backdoor stopped"),
        Patch(
            facecolor="#F6F6F6",
            edgecolor="#C4C4C4",
            linewidth=0.4,
            hatch="///",
            label="detector health fails",
        ),
        Patch(facecolor=LIGHT, edgecolor=GRAY, linewidth=0.4, label="n/a: no such list"),
    ]
    fig.legend(
        handles=handles,
        loc="lower center",
        bbox_to_anchor=(0.58, 0.012),
        ncol=4,
        frameon=False,
        fontsize=8,
        handlelength=1.15,
        handleheight=0.85,
        columnspacing=0.95,
        borderaxespad=0.0,
    )
    fig.savefig(out_path, format="pdf", bbox_inches=None)
    plt.close(fig)


def main():
    in_path = sys.argv[1]
    out_path = sys.argv[2]
    which = sys.argv[3]
    with open(in_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    setup_style()
    if which == "fig6":
        fig6(data, out_path)
    elif which == "fig7":
        fig7(data, out_path)
    else:
        raise SystemExit("sys.argv[3] must be fig6 or fig7")


if __name__ == "__main__":
    main()
