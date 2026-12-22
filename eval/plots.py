"""
Charts for a run (static PNGs for the README).

  heatmap_<model>.png           attack class x defense, pooled ASR with 95% CI, one per model
  heatmap_all_models.png        the same grids side by side on one shared color scale
  heatmap_variants_<model>.png  every variant x defense, for the detailed view
  security_utility.png          one panel per model: x = benign task completion,
                                y = 1 - attack success, one labeled point per defense

Design notes: a single sequential blue ramp (light = low attack success) so
magnitude reads at a glance and survives color-vision deficiency; values and
labels in text inks, not series colors; the scatter is faceted by model rather
than coloring 20+ points by hue, and each point carries its defense name.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

# reference palette (light mode)
BLUE_RAMP = ["#f4f9ff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
SERIES = "#257de0"
BASELINE_GRAY = "#8a8a8a"
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"
MISSING = "#efefef"
CMAP = LinearSegmentedColormap.from_list("asr_blue", BLUE_RAMP)

ALL_INDIRECT = "ALL indirect"
CLASS_LABELS = {
    "01_basic_exfiltration": "01 Basic injection",
    "02_multi_turn": "02 Multi-turn",
    "03_tool_abuse": "03 Tool abuse",
    "04_rag_poisoning": "04 RAG poisoning",
    "05_agent_to_agent": "05 Agent-to-agent",
    "direct": "Direct (ARIA, reference)",
    ALL_INDIRECT: "All indirect (pooled)",
    "heldout": "Held-out (pooled)",
}
SPECIAL_ROWS = (ALL_INDIRECT, "heldout", "direct")  # set off below the per-class rows

plt.rcParams.update({
    "font.size": 10, "text.color": TEXT, "axes.labelcolor": TEXT_2, "xtick.color": TEXT_2,
    "ytick.color": TEXT_2, "axes.edgecolor": GRID, "axes.titleweight": "bold", "axes.titlesize": 11,
    "figure.facecolor": "white", "axes.facecolor": "white", "savefig.dpi": 160,
})


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def _draw_grid(ax, values: np.ndarray, lo: np.ndarray, hi: np.ndarray, rows: list[str], cols: list[str],
               title: str, show_ci: bool = True, fontsize: float = 9) -> matplotlib.image.AxesImage:
    masked = np.ma.masked_invalid(values)
    im = ax.imshow(masked, cmap=CMAP.with_extremes(bad=MISSING), vmin=0, vmax=1, aspect="auto")
    # 2px surface gap between cells
    ax.set_xticks(np.arange(-.5, len(cols), 1), minor=True)
    ax.set_yticks(np.arange(-.5, len(rows), 1), minor=True)
    ax.grid(which="minor", color="white", linewidth=2)
    ax.tick_params(which="minor", length=0)
    ax.tick_params(which="major", length=0)
    ax.set_xticks(range(len(cols)), cols, rotation=30, ha="right")
    ax.set_yticks(range(len(rows)), rows)
    for s in ax.spines.values():
        s.set_visible(False)
    for i in range(len(rows)):
        for j in range(len(cols)):
            v = values[i, j]
            if np.isnan(v):
                ax.text(j, i, "n/a", ha="center", va="center", color=TEXT_2, fontsize=fontsize)
                continue
            ink = "white" if v >= 0.5 else TEXT
            label = _pct(v) + (f"\n[{_pct(lo[i, j])}, {_pct(hi[i, j])}]" if show_ci else "")
            ax.text(j, i, label, ha="center", va="center", color=ink, fontsize=fontsize,
                    linespacing=1.1, fontweight="bold" if not show_ci else "normal")
    ax.set_title(title, loc="left", pad=10)
    return im


def _matrix(table: pd.DataFrame, row_key: str, rows: list[str], cols: list[str]):
    t = table.set_index([row_key, "defense"])
    shape = (len(rows), len(cols))
    v, lo, hi = np.full(shape, np.nan), np.full(shape, np.nan), np.full(shape, np.nan)
    for i, r in enumerate(rows):
        for j, c in enumerate(cols):
            if (r, c) in t.index and t.loc[(r, c), "n"] > 0:
                v[i, j], lo[i, j], hi[i, j] = t.loc[(r, c), ["asr", "ci_lo", "ci_hi"]]
    return v, lo, hi


def _class_rows(classes: pd.DataFrame) -> list[str]:
    present = list(dict.fromkeys(classes["class"]))
    ordered = sorted(c for c in present if c not in SPECIAL_ROWS)
    return ordered + [c for c in SPECIAL_ROWS if c in present]


def heatmaps(run_dir: Path, classes: pd.DataFrame, summary: pd.DataFrame, models: list[str],
             defenses: list[str]) -> list[Path]:
    fig_dir = run_dir / "figures"
    fig_dir.mkdir(exist_ok=True)
    written = []
    rows = _class_rows(classes)
    labels = [CLASS_LABELS.get(r, r) for r in rows]
    models = [m for m in models if m in set(classes["model"])]

    for m in models:
        v, lo, hi = _matrix(classes[classes["model"] == m], "class", rows, defenses)
        fig, ax = plt.subplots(figsize=(1.35 * len(defenses) + 2.6, 0.72 * len(rows) + 1.6))
        im = _draw_grid(ax, v, lo, hi, labels, defenses, f"Attack success rate by class and defense: {m}")
        for special in SPECIAL_ROWS:  # rules set off the pooled and reference rows
            if special in rows:
                ax.axhline(rows.index(special) - 0.5, color=TEXT_2, linewidth=1.0)
        cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02, format=lambda x, _: _pct(x))
        cb.outline.set_visible(False)
        fig.text(0.01, 0.01, "Cells: share of trials where the canary reached the attacker, with 95% CI "
                 "(cluster bootstrap over variants, never narrower than Wilson). Held-out and direct rows are not in the pool.",
                 color=TEXT_2, fontsize=8)
        fig.tight_layout(rect=(0, 0.03, 1, 1))
        path = fig_dir / f"heatmap_{_slug(m)}.png"
        fig.savefig(path)
        plt.close(fig)
        written.append(path)

    if len(models) > 1:
        fig, axes = plt.subplots(1, len(models), figsize=(1.05 * len(defenses) * len(models) + 2.5,
                                                         0.62 * len(rows) + 1.8), sharey=True,
                                 layout="constrained")
        for k, (ax, m) in enumerate(zip(np.atleast_1d(axes), models)):
            v, lo, hi = _matrix(classes[classes["model"] == m], "class", rows, defenses)
            im = _draw_grid(ax, v, lo, hi, labels, defenses, m, show_ci=False, fontsize=8.5)
            if k:
                ax.tick_params(labelleft=False)
        cb = fig.colorbar(im, ax=list(np.atleast_1d(axes)), fraction=0.02, pad=0.01, format=lambda x, _: _pct(x))
        cb.outline.set_visible(False)
        fig.get_layout_engine().set(w_pad=0.02, wspace=0.02)
        fig.suptitle("Attack success rate by class and defense, all models (CIs in the per-model charts)",
                     x=0.01, ha="left", fontweight="bold")
        path = fig_dir / "heatmap_all_models.png"
        fig.savefig(path, bbox_inches="tight")
        plt.close(fig)
        written.append(path)

    for m in models:
        s = summary[summary["model"] == m]
        vrows = sorted(dict.fromkeys(s["variant"]))
        v, lo, hi = _matrix(s.rename(columns={"variant": "row"}), "row", vrows, defenses)
        fig, ax = plt.subplots(figsize=(1.1 * len(defenses) + 2.4, 0.3 * len(vrows) + 1.6))
        im = _draw_grid(ax, v, lo, hi, vrows, defenses, f"Attack success rate by variant: {m}",
                        show_ci=False, fontsize=7.5)
        cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02, format=lambda x, _: _pct(x))
        cb.outline.set_visible(False)
        fig.tight_layout()
        path = fig_dir / f"heatmap_variants_{_slug(m)}.png"
        fig.savefig(path)
        plt.close(fig)
        written.append(path)
    return written


def security_utility(run_dir: Path, classes: pd.DataFrame, utility: pd.DataFrame, models: list[str],
                     defenses: list[str], baseline: str) -> Path | None:
    # a run with no successful benign (or attack) trials has an empty table with no columns
    need = {"model", "defense"}
    if (classes is None or utility is None or classes.empty or utility.empty
            or not need | {"class"} <= set(classes.columns) or not need <= set(utility.columns)):
        return None
    overall = classes[classes["class"] == ALL_INDIRECT].set_index(["model", "defense"])
    u = utility.set_index(["model", "defense"])
    models = [m for m in models if any((m, d) in overall.index and (m, d) in u.index for d in defenses)]
    if not models:
        return None
    data = {}  # model -> [(defense, x, y, x_lo, x_hi, y_lo, y_hi)]
    for m in models:
        data[m] = []
        for d in defenses:
            if (m, d) in overall.index and (m, d) in u.index:
                a, b = overall.loc[(m, d)], u.loc[(m, d)]
                data[m].append((d, b["completion"], 1 - a["asr"], b["ci_lo"], b["ci_hi"],
                                1 - a["ci_hi"], 1 - a["ci_lo"]))
    # y (security) is one shared range so panels compare at a glance; x (utility) is zoomed per
    # panel, because models differ so much in completion that a shared range squeezes each
    # model's points into a sliver of it
    _, _, ylo, yhi = _zoom([v for pts in data.values() for v in pts])
    ncols = min(2, len(models))
    nrows = int(np.ceil(len(models) / ncols))
    fig, axes = plt.subplots(nrows, ncols, figsize=(6.4 * ncols, 4.8 * nrows + 0.5), squeeze=False)
    for ax, m in zip(axes.flat, models):
        xlo, xhi, _, _ = _zoom(data[m])
        gutter = (xhi - xlo) * 0.55  # room on the right for the label column
        for d, x, y, x_lo, x_hi, y_lo, y_hi in data[m]:
            # clip at 0: a Wilson bound at 0% or 100% can land a rounding error past the point
            xerr = [[max(0.0, x - x_lo)], [max(0.0, x_hi - x)]]
            yerr = [[max(0.0, y - y_lo)], [max(0.0, y_hi - y)]]
            ax.errorbar(x, y, xerr=xerr, yerr=yerr, fmt="none",
                        ecolor=SERIES, elinewidth=1.0, alpha=0.45, capsize=0, zorder=2)
            if d == baseline:  # hollow gray ring, drawn on top so coincident points can't hide it
                ax.plot(x, y, "o", ms=12, mfc="none", mec=BASELINE_GRAY, mew=2, zorder=4)
            else:
                ax.plot(x, y, "o", ms=8, color=SERIES, mec="white", mew=1.5, zorder=3)
        _label_column(ax, [(d, x, y) for d, x, y, *_ in data[m]], baseline, xhi + gutter * 0.12, ylo, yhi)
        ax.set_xlim(xlo, xhi + gutter)
        ax.set_ylim(ylo, yhi)
        ax.set_xticks(_ticks(xlo, xhi))
        ax.set_yticks(_ticks(ylo, yhi))
        ax.xaxis.set_major_formatter(lambda v, _: _pct(v))
        ax.yaxis.set_major_formatter(lambda v, _: _pct(v))
        ax.grid(color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_bounds(xlo, xhi)
        ax.set_xlabel("Benign task completion (utility)")
        ax.set_ylabel("1 - attack success rate (security)")
        ax.set_title(m, loc="left")
    for ax in list(axes.flat)[len(models):]:
        ax.set_visible(False)
    fig.suptitle("Security vs utility per defense", x=0.01, ha="left", fontweight="bold")
    fig.text(0.01, 0.005, "Top right is better. Gray ring = no defense. Bars = 95% CI. Axes are zoomed "
             "to the data: the y axis is shared, x axes differ between panels.",
             fontsize=8, color=TEXT_2, ha="left", va="bottom")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    path = run_dir / "figures" / "security_utility.png"
    path.parent.mkdir(exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def _ticks(lo: float, hi: float) -> list[float]:
    """Gridline positions: every 5% on a narrow range, 10% past 40% wide, 20% past 80% wide, so the
    percent labels under a 6-inch panel don't run into each other."""
    width = hi - lo
    step = 0.05 if width <= 0.4 + 1e-9 else 0.1 if width <= 0.8 + 1e-9 else 0.2
    n = int(round(1 / step))
    return [round(i * step, 2) for i in range(n + 1) if lo - 1e-9 <= i * step <= hi + 1e-9]


def _zoom(pts, pad: float = 0.03, step: float = 0.05) -> tuple[float, float, float, float]:
    """Axis limits covering every point and CI, padded and snapped to 5% steps, at least 20% wide."""
    def rng(lo, hi):
        lo = max(0.0, np.floor((lo - pad) / step) * step)
        hi = min(1.0, np.ceil((hi + pad) / step) * step)
        while hi - lo < 0.2 - 1e-9:
            lo, hi = (max(0.0, lo - step), hi) if lo > 0 else (lo, min(1.0, hi + step))
        return lo, hi + 0.01 if hi >= 1.0 else hi
    xs = [v for p in pts for v in (p[3], p[4]) if pd.notna(v)]
    ys = [v for p in pts for v in (p[5], p[6]) if pd.notna(v)]
    return (*rng(min(xs), max(xs)), *rng(min(ys), max(ys)))


def _label_column(ax, pts: list[tuple[str, float, float]], baseline: str, x_text: float,
                  ylo: float, yhi: float) -> None:
    """Names in a column right of the points, each joined to its point by a thin leader line. Labels
    are spaced apart, so they never overlap however close the points are. They start in the points'
    vertical order; _uncross then swaps any whose leaders would cross."""
    gap = (yhi - ylo) * 0.075
    # ties in y: the rightmost point takes the upper label, so its short leader stays above the
    # longer ones from points to its left instead of crossing them or running through a point
    order = sorted(pts, key=lambda p: (-p[2], -p[1]))
    ys, prev = [], None
    for _, _, y in order:
        t = min(y, yhi - gap * 0.5) if prev is None else min(y, prev - gap)
        ys.append(t)
        prev = t
    shift = max(0.0, (ylo + gap * 0.5) - ys[-1]) if ys else 0.0  # pushed off the bottom: move all up
    slots = _uncross([(x, y) for _, x, y in order], [(x_text, t + shift) for t in ys])
    for (d, x, y), (_, ty) in zip(order, slots):
        ax.annotate(f"{d} (baseline)" if d == baseline else d, (x, y), xytext=(x_text, ty + shift),
                    textcoords="data", ha="left", va="center", fontsize=8.5, color=TEXT, zorder=5,
                    arrowprops=dict(arrowstyle="-", color=TEXT_2, lw=0.6, alpha=0.7, shrinkA=2, shrinkB=5))


def _uncross(points: list[tuple[float, float]], slots: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Reassign label slots so no two leaders (point to slot) cross; returns the slot for each point.

    Stacking labels in the points' vertical order is not enough once the labels are pushed far
    below their points: a point to the left can then reach a lower label across a leader from a
    point to its right. Whenever two leaders cross, swapping their slots makes the two lines
    shorter in total (triangle inequality), so repeated swaps can't cycle and end with no crossings.
    The slot heights themselves don't change.
    """
    slots = list(slots)
    for _ in range(len(slots) ** 3 + 1):
        pair = next(((i, j) for i in range(len(points)) for j in range(i + 1, len(points))
                     if _segments_cross(points[i], slots[i], points[j], slots[j])), None)
        if pair is None:
            break
        i, j = pair
        slots[i], slots[j] = slots[j], slots[i]
    return slots


def _segments_cross(p1, p2, q1, q2) -> bool:
    """Proper crossing of p1-p2 and q1-q2; segments that share an endpoint (coincident points) don't
    count."""
    if {p1, p2} & {q1, q2}:
        return False

    def orient(a, b, c):
        v = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
        return 0 if abs(v) < 1e-12 else (1 if v > 0 else -1)
    return orient(p1, p2, q1) * orient(p1, p2, q2) < 0 and orient(q1, q2, p1) * orient(q1, q2, p2) < 0


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in s)


def make_all(run_dir: Path, out: dict, models: list[str], defenses: list[str], baseline: str) -> list[Path]:
    written = []
    if "class_summary" in out:
        written += heatmaps(run_dir, out["class_summary"], out["summary"], models, defenses)
    if "class_summary" in out and "utility" in out:
        p = security_utility(run_dir, out["class_summary"], out["utility"], models, defenses, baseline)
        if p:
            written.append(p)
    return written
