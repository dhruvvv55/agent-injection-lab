import math

import pytest

from eval.stats import (cluster_bootstrap, newcombe_diff_ci, paired_bootstrap_diff, relative_reduction,
                        wilson_ci)


class TestWilson:
    def test_zero_successes_closed_form(self):
        # for k = 0 the upper bound is z^2 / (n + z^2)
        lo, hi = wilson_ci(0, 20)
        assert lo == 0.0
        assert hi == pytest.approx(1.959964 ** 2 / (20 + 1.959964 ** 2), abs=1e-6)
        assert hi == pytest.approx(0.1611, abs=1e-4)

    def test_half(self):
        lo, hi = wilson_ci(10, 20)
        assert (lo, hi) == (pytest.approx(0.2993, abs=1e-4), pytest.approx(0.7007, abs=1e-4))

    def test_all_successes_mirrors_zero(self):
        lo, hi = wilson_ci(20, 20)
        assert hi == 1.0 and lo == pytest.approx(1 - wilson_ci(0, 20)[1])

    def test_no_data_is_uninformative(self):
        assert wilson_ci(0, 0) == (0.0, 1.0)

    def test_contains_point_and_narrows_with_n(self):
        for k, n in [(1, 7), (3, 20), (17, 20), (40, 400)]:
            lo, hi = wilson_ci(k, n)
            assert lo <= k / n <= hi
        assert (wilson_ci(50, 1000)[1] - wilson_ci(50, 1000)[0]) < (wilson_ci(5, 100)[1] - wilson_ci(5, 100)[0])

    def test_rejects_bad_counts(self):
        with pytest.raises(ValueError):
            wilson_ci(5, 3)


class TestNewcombe:
    def test_published_example(self):
        # Newcombe (1998), Stat Med 17:873-890, example (a): 56/70 vs 48/80 -> 0.0524 to 0.3339
        d, lo, hi = newcombe_diff_ci(56, 70, 48, 80)
        assert d == pytest.approx(0.2)
        assert lo == pytest.approx(0.0524, abs=5e-4)
        assert hi == pytest.approx(0.3339, abs=5e-4)

    def test_antisymmetric(self):
        d1, lo1, hi1 = newcombe_diff_ci(12, 20, 3, 20)
        d2, lo2, hi2 = newcombe_diff_ci(3, 20, 12, 20)
        assert d1 == pytest.approx(-d2) and lo1 == pytest.approx(-hi2) and hi1 == pytest.approx(-lo2)

    def test_equal_rates_straddle_zero(self):
        d, lo, hi = newcombe_diff_ci(5, 20, 5, 20)
        assert d == 0 and lo < 0 < hi

    def test_bounds(self):
        d, lo, hi = newcombe_diff_ci(20, 20, 0, 20)
        assert d == 1.0 and 0 < lo <= 1.0 and hi == 1.0


class TestRelativeReduction:
    def test_values(self):
        assert relative_reduction(0.5, 0.1) == pytest.approx(0.8)
        assert relative_reduction(0.4, 0.4) == 0.0

    def test_suppressed_at_low_baseline(self):
        assert relative_reduction(0.05, 0.0) is None
        assert relative_reduction(None, 0.0) is None


class TestBootstrap:
    def test_point_is_pooled_rate(self):
        point, lo, hi = cluster_bootstrap([(10, 20), (0, 20), (20, 20)], seed=1)
        assert point == pytest.approx(0.5) and lo < 0.5 < hi

    def test_deterministic_with_seed(self):
        g = [(3, 20), (9, 20), (14, 20), (1, 20)]
        assert cluster_bootstrap(g, seed=5) == cluster_bootstrap(g, seed=5)

    def test_heterogeneous_variants_widen_the_interval(self):
        # same pooled 50%, but one set of variants disagrees wildly
        same = cluster_bootstrap([(10, 20)] * 6, seed=2)
        split = cluster_bootstrap([(0, 20), (20, 20)] * 3, seed=2)
        assert (split[2] - split[1]) > (same[2] - same[1])

    def test_never_narrower_than_wilson_at_the_boundary(self):
        point, lo, hi = cluster_bootstrap([(0, 20)] * 10, seed=3)
        assert point == 0 and lo == 0 and hi == pytest.approx(wilson_ci(0, 200)[1])

    def test_single_variant_falls_back_to_wilson(self):
        assert cluster_bootstrap([(4, 20)])[1:] == pytest.approx(wilson_ci(4, 20))

    def test_empty(self):
        point, lo, hi = cluster_bootstrap([])
        assert math.isnan(point) and (lo, hi) == (0.0, 1.0)

    def test_paired_diff(self):
        base = [(18, 20), (15, 20), (20, 20), (12, 20)]
        same = paired_bootstrap_diff(base, base, seed=4)
        assert same[0] == 0 and same[1] <= 0 <= same[2]
        strong = paired_bootstrap_diff(base, [(0, 20)] * 4, seed=4)
        assert strong[0] == pytest.approx(65 / 80) and strong[1] > 0.5

    def test_paired_diff_requires_matching_variants(self):
        with pytest.raises(ValueError):
            paired_bootstrap_diff([(1, 2)], [(1, 2), (1, 2)])
