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
