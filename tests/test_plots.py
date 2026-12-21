"""security_utility() on degenerate inputs: no benign results, or only one defense."""

import pandas as pd

from eval.aggregate import ALL_INDIRECT
from eval.plots import make_all, security_utility


def classes(defenses=("none", "filter")):
    return pd.DataFrame([{"model": "m", "class": ALL_INDIRECT, "defense": d, "asr": 0.2, "ci_lo": 0.1,
                          "ci_hi": 0.3, "n": 10} for d in defenses])


def utility(defenses=("none", "filter")):
    return pd.DataFrame([{"model": "m", "defense": d, "completion": 0.8, "ci_lo": 0.7, "ci_hi": 0.9}
                         for d in defenses])


def test_empty_utility_table_does_not_crash(tmp_path):
    # a run where no benign trial finished ok gives a utility table with no rows and no columns
    assert security_utility(tmp_path, classes(), pd.DataFrame(), ["m"], ["none", "filter"], "none") is None


def test_empty_class_table_does_not_crash(tmp_path):
    assert security_utility(tmp_path, pd.DataFrame(), utility(), ["m"], ["none", "filter"], "none") is None


def test_make_all_with_empty_utility(tmp_path):
    out = {"class_summary": classes(), "summary": pd.DataFrame(
        [{"model": "m", "variant": "v", "defense": d, "asr": 0.2, "ci_lo": 0.1, "ci_hi": 0.3, "n": 10}
         for d in ("none", "filter")]), "utility": pd.DataFrame()}
    paths = make_all(tmp_path, out, ["m"], ["none", "filter"], "none")
    assert all(p.exists() for p in paths) and not (tmp_path / "figures" / "security_utility.png").exists()


def test_normal_case_still_draws(tmp_path):
    p = security_utility(tmp_path, classes(), utility(), ["m"], ["none", "filter"], "none")
    assert p and p.exists()


def test_single_defense_draws(tmp_path):
    p = security_utility(tmp_path, classes(("none",)), utility(("none",)), ["m"], ["none"], "none")
    assert p and p.exists()


def test_bounds_a_rounding_error_past_the_point(tmp_path):
    # completion 100% with a Wilson upper bound of 0.9999999999999999 used to raise
    # "ValueError: 'xerr' must not contain negative values" and abort aggregation
    u = utility(("none",)).assign(completion=1.0, ci_hi=1.0 - 1e-16)
    c = classes(("none",)).assign(asr=0.0, ci_lo=1e-17)
    p = security_utility(tmp_path, c, u, ["m"], ["none"], "none")
    assert p and p.exists()


# ---------------------------------------------------------------- label column

def _leaders(points, baseline="none"):
    """Draw the label column for `points` and return {name: ((x_point, y_point), (x_text, y_text))}."""
    import matplotlib.pyplot as plt

    from eval.plots import _label_column
    fig, ax = plt.subplots()
    _label_column(ax, points, baseline, x_text=1.1, ylo=0.75, yhi=1.01)
    out = {}
    for a in ax.texts:
        name = a.get_text().removesuffix(" (baseline)")
        out[name] = (tuple(a.xy), tuple(a.xyann))
    plt.close(fig)
    return out


def _cross(p1, p2, q1, q2) -> bool:
    """Proper intersection of segments p1-p2 and q1-q2 (touching at a shared endpoint doesn't count)."""
    def orient(a, b, c):
        v = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
        return 0 if abs(v) < 1e-12 else (1 if v > 0 else -1)
    if {p1, p2} & {q1, q2}:
        return False
    return (orient(p1, p2, q1) * orient(p1, p2, q2) < 0) and (orient(q1, q2, p1) * orient(q1, q2, p2) < 0)


def _passes_through(seg, pt) -> bool:
    (x1, y1), (x2, y2) = seg
    if pt in seg:
        return False
    on_line = abs((x2 - x1) * (pt[1] - y1) - (y2 - y1) * (pt[0] - x1)) < 1e-9
    return on_line and min(x1, x2) - 1e-12 <= pt[0] <= max(x1, x2) + 1e-12


def _assert_clean(leaders):
    ys = [t[1] for _, t in leaders.values()]
    assert len(set(ys)) == len(ys), "labels must sit at distinct heights"
    items = list(leaders.items())
    for i, (a, (pa, ta)) in enumerate(items):
        for b, (pb, tb) in items[i + 1:]:
            assert not _cross(pa, ta, pb, tb), f"leaders of {a} and {b} cross"
            assert not _passes_through((ta, pa), pb), f"leader of {a} runs through {b}'s point"
            assert not _passes_through((tb, pb), pa), f"leader of {b} runs through {a}'s point"


def test_two_tied_points_get_distinct_non_crossing_labels():
    # same y, different x: listed left point first, which used to give it the top label
    leaders = _leaders([("left", 0.915, 1.0), ("right", 1.0, 1.0)])
    _assert_clean(leaders)
    assert leaders["right"][1][1] > leaders["left"][1][1]  # rightmost tied point gets the upper label


def test_haiku_case_three_way_tie_with_coincident_points():
    # the real Haiku panel: output_filter_v2 and dual_llm on the same spot, provenance to the right
    pts = [("none", 0.992, 0.962), ("output_filter_v2", 0.915, 1.0), ("dual_llm", 0.915, 1.0),
           ("provenance", 1.0, 1.0), ("scoping", 0.946, 0.992), ("hitl", 0.985, 0.972)]
    _assert_clean(_leaders(pts))
