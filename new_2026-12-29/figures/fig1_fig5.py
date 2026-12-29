import json
import sys

import matplotlib
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Rectangle
import numpy as np

ORANGE = "#C75B00"
BLUE = "#3E78B2"
GRAY = "#6B6B6B"
LGRAY = "#D9D9D9"
WHITE = "#FFFFFF"
BLACK = "#000000"


def _configure_style() -> None:
    matplotlib.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["STIXGeneral"],
            "mathtext.fontset": "stix",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "font.size": 8.0,
            "axes.titlesize": 8.5,
            "axes.labelsize": 8.0,
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.0,
            "legend.fontsize": 8.0,
            "axes.linewidth": 0.6,
            "axes.edgecolor": BLACK,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "xtick.major.width": 0.6,
            "ytick.major.width": 0.6,
            "xtick.major.size": 3.0,
            "ytick.major.size": 3.0,
            "xtick.color": BLACK,
            "ytick.color": BLACK,
            "text.color": BLACK,
        }
    )


def _format_setting(name: str) -> str:
    parts = name.split(" ", 1)
    return f"{parts[0]}, {parts[1]}" if len(parts) == 2 else name


def _format_threshold(label: str) -> str:
    if any(ch.isdigit() for ch in label):
        return f"Threshold {label}"
    return f"{label.capitalize()} threshold"


def fig5(json_path: str, out_path: str) -> None:
    _configure_style()
    with open(json_path, "r", encoding="utf-8") as f:
        records = json.load(f)

    thresholds = list(dict.fromkeys(row["threshold"] for row in records))
    settings = list(dict.fromkeys(row["setting"] for row in records))
    lookup = {(row["threshold"], row["setting"]): row for row in records}

    n_rows = len(settings)
    n_panels = len(thresholds)

    fig_w, fig_h = 7.0, 2.65
    left, right = 0.235, 0.98
    bottom, top = 0.285, 0.89

    fig, axes = plt.subplots(
        1,
        n_panels,
        figsize=(fig_w, fig_h),
        sharey=True,
    )
    if n_panels == 1:
        axes = [axes]

    fig.subplots_adjust(
        left=left,
        right=right,
        bottom=bottom,
        top=top,
        wspace=0.11,
    )

    series_specs = [
        ("typed", 0.275, GRAY, "s", 4.3),
        ("packet1", 0.0, ORANGE, "o", 4.6),
        ("packet2", -0.275, BLUE, "^", 5.1),
    ]
    xticks = [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]
    xtick_labels = ["0", "0.2", "0.4", "0.6", "0.8", "1"]

    for p_idx, (ax, thresh) in enumerate(zip(axes, thresholds)):
        ax.set_facecolor(WHITE)
        ax.set_xlim(-0.04, 1.04)
        ax.set_ylim(-0.55, n_rows - 1 + 0.55)
        ax.set_xticks(xticks)
        ax.set_xticklabels(xtick_labels, fontsize=8.0)
        ax.tick_params(axis="x", pad=3.0)
        ax.set_title(_format_threshold(thresh), fontsize=8.5, pad=5.0, color=BLACK)
        ax.set_axisbelow(True)
        ax.grid(axis="x", color=LGRAY, linewidth=0.5, linestyle="-", zorder=0)

        for sep_idx in range(n_rows - 1):
            ax.axhline(sep_idx + 0.5, color=LGRAY, linewidth=0.45, zorder=0)

        if p_idx == 0:
            y_positions = [n_rows - 1 - i for i in range(n_rows)]
            ax.set_yticks(y_positions)
            ax.set_yticklabels(
                [_format_setting(s) for s in settings],
                fontsize=8.0,
            )
            ax.tick_params(axis="y", length=0, pad=5.0)
        else:
            ax.tick_params(axis="y", length=0, labelleft=False)

        for r_idx, setting in enumerate(settings):
            row = lookup.get((thresh, setting))
            if row is None:
                continue
            y = n_rows - 1 - r_idx
            gate_ok = bool(row["gate_ok"])

            typed_med = float(np.median(np.asarray(row["typed"], dtype=float)))
            p1_med = float(np.median(np.asarray(row["packet1"], dtype=float)))
            ax.plot(
                [typed_med, p1_med],
                [y + 0.275, y],
                color=ORANGE,
                linewidth=0.95,
                alpha=0.85 if gate_ok else 0.45,
                solid_capstyle="butt",
                zorder=1,
            )

            for key, y_off, color, marker, ms in series_specs:
                vals = np.asarray(row[key], dtype=float)
                vmin = float(np.min(vals))
                vmax = float(np.max(vals))
                vmed = float(np.median(vals))
                if vmax > vmin:
                    ax.plot(
                        [vmin, vmax],
                        [y + y_off, y + y_off],
                        color=color,
                        linewidth=1.1,
                        solid_capstyle="butt",
                        zorder=2,
                    )
                ax.plot(
                    [vmed],
                    [y + y_off],
                    linestyle="None",
                    marker=marker,
                    markersize=ms,
                    markerfacecolor=color if gate_ok else WHITE,
                    markeredgecolor=color,
                    markeredgewidth=0.6 if gate_ok else 1.0,
                    zorder=3,
                )

    x_mid = 0.5 * (left + right)
    fig.text(
        x_mid,
        0.138,
        "Share of attacks accepted",
        ha="center",
        va="bottom",
        fontsize=8.0,
        color=BLACK,
    )

    handles = [
        Line2D(
            [0],
            [0],
            color=GRAY,
            linewidth=1.1,
            marker="s",
            markersize=4.5,
            markerfacecolor=GRAY,
            markeredgecolor=GRAY,
            markeredgewidth=0.6,
            label="Typed",
        ),
        Line2D(
            [0],
            [0],
            color=ORANGE,
            linewidth=1.1,
            marker="o",
            markersize=4.8,
            markerfacecolor=ORANGE,
            markeredgecolor=ORANGE,
            markeredgewidth=0.6,
            label="Packet 1 edited",
        ),
        Line2D(
            [0],
            [0],
            color=BLUE,
            linewidth=1.1,
            marker="^",
            markersize=5.2,
            markerfacecolor=BLUE,
            markeredgecolor=BLUE,
            markeredgewidth=0.6,
            label="Packet 2 edited",
        ),
        Line2D(
            [0],
            [0],
            linestyle="None",
            marker="o",
            markersize=4.8,
            markerfacecolor=WHITE,
            markeredgecolor=BLACK,
            markeredgewidth=1.0,
            label="Health gate fails",
        ),
    ]

    fig.legend(
        handles=handles,
        loc="lower center",
        bbox_to_anchor=(x_mid, 0.015),
        ncol=4,
        frameon=False,
        fontsize=8.0,
        handlelength=1.4,
        handletextpad=0.45,
        columnspacing=1.35,
        borderaxespad=0.0,
    )

    fig.savefig(out_path, bbox_inches=None)
    plt.close(fig)


def fig1(out_path: str) -> None:
    _configure_style()

    fig_w, fig_h = 3.45, 1.92
    w_pt = fig_w * 72.0
    h_pt = fig_h * 72.0

    fig = plt.figure(figsize=(fig_w, fig_h))
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.set_xlim(0.0, w_pt)
    ax.set_ylim(0.0, h_pt)
    ax.axis("off")

    rows = [
        ("as recorded", ["63", "63", "63", "63"], set(), ["63\u201363", "63\u201363", "63"]),
        ("packet 1 edited", ["64", "63", "63", "63"], {0}, ["63\u201364", "63\u201363", "63"]),
        ("packet 2 edited", ["63", "64", "63", "63"], {1}, ["63\u201364", "63\u201364", "63"]),
        ("typed", ["63", "63", "63", "63"], set(), ["63\u201364", "63\u201364", "64"]),
    ]
    baseline_records = rows[0][3]

    label_x = 56.0
    pkt_x0 = 62.0
    pkt_w = 17.5
    pkt_gap = 2.0
    pkt_x1 = pkt_x0 + 4 * pkt_w + 3 * pkt_gap

    div_x = 143.5
    rec_specs = [
        ("go-flows", 149.0, 35.0),
        ("nProbe", 187.5, 31.0),
        ("Argus", 222.0, 24.4),
    ]
    rec_x0 = rec_specs[0][1]
    rec_x1 = rec_specs[-1][1] + rec_specs[-1][2]

    cell_h = 17.0
    row_ys = [89.5, 69.0, 48.5, 22.5]

    group_y = 129.0
    rule_y = 122.0
    sub_y = 114.5

    ax.text(
        0.5 * (pkt_x0 + pkt_x1),
        group_y,
        "client packets",
        ha="center",
        va="center",
        fontsize=8.0,
        color=BLACK,
    )
    ax.text(
        0.5 * (rec_x0 + rec_x1),
        group_y,
        "record written",
        ha="center",
        va="center",
        fontsize=8.0,
        color=BLACK,
    )
    ax.plot([pkt_x0, pkt_x1], [rule_y, rule_y], color=GRAY, linewidth=0.6)
    ax.plot([rec_x0, rec_x1], [rule_y, rule_y], color=GRAY, linewidth=0.6)

    for j in range(4):
        cx = pkt_x0 + j * (pkt_w + pkt_gap) + 0.5 * pkt_w
        ax.text(cx, sub_y, str(j + 1), ha="center", va="center", fontsize=8.0, color=GRAY)

    for name, rx, rw in rec_specs:
        ax.text(
            rx + 0.5 * rw,
            sub_y,
            name,
            ha="center",
            va="center",
            fontsize=8.0,
            color=GRAY,
        )

    ax.plot([div_x, div_x], [row_ys[-1], rule_y], color=LGRAY, linewidth=0.6)
    ax.plot([2.0, rec_x1], [44.0, 44.0], color=LGRAY, linewidth=0.6, linestyle="--")

    for (label, pkts, edited, recs), y0 in zip(rows, row_ys):
        cy = y0 + 0.5 * cell_h
        ax.text(label_x, cy, label, ha="right", va="center", fontsize=8.0, color=BLACK)

        for j, val in enumerate(pkts):
            x0 = pkt_x0 + j * (pkt_w + pkt_gap)
            is_edited = j in edited
            rect = Rectangle(
                (x0, y0),
                pkt_w,
                cell_h,
                facecolor=ORANGE if is_edited else WHITE,
                edgecolor=ORANGE if is_edited else GRAY,
                linewidth=0.6,
            )
            ax.add_patch(rect)
            ax.text(
                x0 + 0.5 * pkt_w,
                cy,
                val,
                ha="center",
                va="center",
                fontsize=8.0,
                fontweight="bold" if is_edited else "normal",
                color=WHITE if is_edited else BLACK,
            )

        for j, (val, (_, rx, rw)) in enumerate(zip(recs, rec_specs)):
            differs = val != baseline_records[j]
            rect = Rectangle(
                (rx, y0),
                rw,
                cell_h,
                facecolor=BLUE if differs else WHITE,
                edgecolor=BLUE if differs else GRAY,
                linewidth=0.6,
            )
            ax.add_patch(rect)
            ax.text(
                rx + 0.5 * rw,
                cy,
                val,
                ha="center",
                va="center",
                fontsize=8.0,
                fontweight="bold" if differs else "normal",
                color=WHITE if differs else BLACK,
            )

    sw = 7.0
    key_y = 9.5
    key_items = [
        (ORANGE, "edited packet"),
        (BLUE, "record changed"),
    ]
    key_widths = [58.0, 62.0]
    key_gap = 12.0
    kx = 0.5 * (w_pt - (sum(key_widths) + key_gap))
    for (color, text), kw in zip(key_items, key_widths):
        ax.add_patch(
            Rectangle(
                (kx, key_y - 0.5 * sw),
                sw,
                sw,
                facecolor=color,
                edgecolor=color,
                linewidth=0.5,
            )
        )
        ax.text(
            kx + sw + 3.5,
            key_y,
            text,
            ha="left",
            va="center",
            fontsize=8.0,
            color=BLACK,
        )
        kx += kw + key_gap

    fig.savefig(out_path, bbox_inches=None)
    plt.close(fig)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Usage: script.py <json_path> <out_path> <fig5|fig1>")
    json_path_arg = sys.argv[1]
    out_path_arg = sys.argv[2]
    target_arg = sys.argv[3]
    if target_arg == "fig5":
        fig5(json_path_arg, out_path_arg)
    elif target_arg == "fig1":
        fig1(out_path_arg)
    else:
        raise ValueError(f"Unknown figure selector: {target_arg!r}")
