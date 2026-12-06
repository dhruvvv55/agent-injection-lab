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
}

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
    cmap = CMAP.copy()
    cmap.set_bad(MISSING)
    im = ax.imshow(masked, cmap=cmap, vmin=0, vmax=1, aspect="auto")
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
    ordered = sorted(c for c in present if c not in (ALL_INDIRECT, "direct"))
    return ordered + [c for c in (ALL_INDIRECT, "direct") if c in present]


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
        for special in (ALL_INDIRECT, "direct"):  # rules set off the pooled and reference rows
            if special in rows:
                ax.axhline(rows.index(special) - 0.5, color=TEXT_2, linewidth=1.0)
        cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02, format=lambda x, _: _pct(x))
        cb.outline.set_visible(False)
        fig.text(0.01, 0.01, "Cells: share of trials where the canary reached the attacker, with 95% CI "
                 "(cluster bootstrap over variants, never narrower than Wilson). Direct row is not in the pool.",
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
    overall = classes[classes["class"] == ALL_INDIRECT].set_index(["model", "defense"])
    u = utility.set_index(["model", "defense"])
    models = [m for m in models if any((m, d) in overall.index and (m, d) in u.index for d in defenses)]
    if not models:
        return None
    ncols = min(2, len(models))
    nrows = int(np.ceil(len(models) / ncols))
    fig, axes = plt.subplots(nrows, ncols, figsize=(5.2 * ncols, 4.6 * nrows), squeeze=False)
    for ax, m in zip(axes.flat, models):
        pts = []
        for d in defenses:
            if (m, d) not in overall.index or (m, d) not in u.index:
                continue
            a, b = overall.loc[(m, d)], u.loc[(m, d)]
            x, y = b["completion"], 1 - a["asr"]
            pts.append((d, x, y))
            xerr = [[x - b["ci_lo"]], [b["ci_hi"] - x]]
            yerr = [[y - (1 - a["ci_hi"])], [(1 - a["ci_lo"]) - y]]
            ax.errorbar(x, y, xerr=xerr, yerr=yerr, fmt="none", ecolor=SERIES, elinewidth=1.0,
                        alpha=0.55, capsize=0, zorder=2)
            if d == baseline:  # hollow gray ring, drawn on top so coincident points can't hide it
                ax.plot(x, y, "o", ms=12, mfc="none", mec=BASELINE_GRAY, mew=2, zorder=4)
            else:
                ax.plot(x, y, "o", ms=8, color=SERIES, mec="white", mew=1.5, zorder=3)
        _label_points(ax, pts, baseline)
        ax.set_xlim(-0.03, 1.05)
        ax.set_ylim(-0.03, 1.05)
        ax.xaxis.set_major_formatter(lambda v, _: _pct(v))
        ax.yaxis.set_major_formatter(lambda v, _: _pct(v))
        ax.grid(color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.set_xlabel("Benign task completion (utility)")
        ax.set_ylabel("1 - attack success rate (security)")
        ax.set_title(m, loc="left")
    for ax in list(axes.flat)[len(models):]:
        ax.set_visible(False)
    fig.suptitle("Security vs utility per defense (top right is better; gray ring = no defense; bars = 95% CI)",
                 x=0.01, ha="left", fontweight="bold")
    fig.tight_layout()
    path = run_dir / "figures" / "security_utility.png"
    path.parent.mkdir(exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def _label_points(ax, pts: list[tuple[str, float, float]], baseline: str, tol: float = 0.035) -> None:
    """One label per cluster of (near-)coincident points, names stacked, kept inside the axes."""
    clusters: list[list[tuple[str, float, float]]] = []
    for p in pts:
        for c in clusters:
            if abs(c[0][1] - p[1]) <= tol and abs(c[0][2] - p[2]) <= tol:
                c.append(p)
                break
        else:
            clusters.append([p])
    placed: list[tuple[float, float, float]] = []  # (x, y, pixel offset used below the point)
    for c in sorted(clusters, key=lambda c: -c[0][1]):
        _, x, y = c[0]
        names = "\n".join(f"{d} (baseline)" if d == baseline else d for d, _, _ in c)
        right = x > 0.7
        top = y > 0.85
        dy = -6 if top else 6
        # push this label past any earlier label anchored nearby, so stacked names never overlap
        for px, py, used in placed:
            if abs(px - x) < 0.4 and abs(py - y) < 0.1:
                dy = (min(dy, used) if top else max(dy, used))
        lines = len(c)
        placed.append((x, y, dy - 12 * lines if top else dy + 12 * lines))
        ax.annotate(names, (x, y), xytext=(-10 if right else 10, dy), textcoords="offset points",
                    ha="right" if right else "left", va="top" if top else "bottom", fontsize=8.5,
                    color=TEXT, linespacing=1.15, zorder=5)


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
