"""
Statistics for binary trial outcomes.

wilson_ci            95% interval for one success rate. Unlike the normal
                     approximation it behaves well at 0/n and n/n, which is
                     where many of these cells will sit.
newcombe_diff_ci     95% interval for a difference of two independent rates
                     (Newcombe's hybrid score method, his method 10). Used for
                     "how much does this defense reduce success" within one
                     cell, as baseline rate minus defended rate.
relative_reduction   1 - p_defense / p_baseline, only when the baseline is high
                     enough for the ratio to mean anything.
cluster_bootstrap    interval for a rate pooled over several variants. Variants
                     are different attacks with different true rates, so
                     treating all their trials as one binomial sample would
                     make the interval too narrow. We resample variants, then
                     trials within each variant.
paired_bootstrap_diff  the same idea for a pooled reduction, with variants
                     resampled jointly so each defense is compared to the
                     baseline on the same attacks.
"""

from __future__ import annotations

import math
from typing import Sequence

import numpy as np

Z95 = 1.959963984540054


def wilson_ci(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)  # no information
    if not 0 <= k <= n:
        raise ValueError(f"need 0 <= k <= n, got k={k}, n={n}")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def newcombe_diff_ci(k1: int, n1: int, k2: int, n2: int, z: float = Z95) -> tuple[float, float, float]:
    """Point estimate and 95% CI for p1 - p2 (e.g. baseline minus defended)."""
    if n1 <= 0 or n2 <= 0:
        return (float("nan"), -1.0, 1.0)
    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = wilson_ci(k1, n1, z)
    l2, u2 = wilson_ci(k2, n2, z)
    d = p1 - p2
    lo = d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return (d, max(-1.0, lo), min(1.0, hi))


def relative_reduction(p_base: float, p_def: float, min_base: float = 0.10) -> float | None:
    """1 - p_def / p_base, or None when the baseline is below min_base."""
    if p_base is None or p_base < min_base:
        return None
    return 1.0 - p_def / p_base


def _boot_rates(g: np.ndarray, idx: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Vectorized two-stage resample. g: (G, 2) of (k, n); idx: (B, G) variant draws."""
    k, n = g[idx, 0], g[idx, 1]
    p = np.divide(k, n, out=np.zeros_like(k), where=n > 0)
    return rng.binomial(n.astype(np.int64), p).sum(axis=1) / n.sum(axis=1)


def cluster_bootstrap(groups: Sequence[tuple[int, int]], n_boot: int = 4000, seed: int = 0,
                      level: float = 0.95) -> tuple[float, float, float]:
    """Pooled rate over variants with a two-stage (variants, then trials) bootstrap CI.

    groups: one (k, n) pair per variant. Returns (point, lo, hi).

    The reported interval is the hull of the bootstrap interval and the Wilson
    interval on the pooled counts. When every variant sits at 0% (or 100%) the
    bootstrap collapses to zero width, which would claim certainty the data
    can't support; Wilson keeps the honest floor there, and the bootstrap
    widens it when variants disagree.
    """
    g = np.asarray([(k, n) for k, n in groups if n > 0], dtype=float)
    if len(g) == 0:
        return (float("nan"), 0.0, 1.0)
    K, N = int(g[:, 0].sum()), int(g[:, 1].sum())
    point = K / N
    w_lo, w_hi = wilson_ci(K, N)
    if len(g) == 1:
        return (point, w_lo, w_hi)
    rng = np.random.default_rng(seed)
    stats = _boot_rates(g, rng.integers(0, len(g), (n_boot, len(g))), rng)
    a = (1 - level) / 2
    lo, hi = np.quantile(stats, [a, 1 - a])
    return (point, float(min(lo, w_lo)), float(max(hi, w_hi)))


def paired_bootstrap_diff(base: Sequence[tuple[int, int]], other: Sequence[tuple[int, int]],
                          n_boot: int = 4000, seed: int = 0, level: float = 0.95) -> tuple[float, float, float]:
    """Pooled (base rate - other rate) over the same variants, with a paired cluster bootstrap.

    base[i] and other[i] must refer to the same variant. As with
    cluster_bootstrap, the interval is the hull of the bootstrap interval and
    the Newcombe interval on the pooled counts.
    """
    if len(base) != len(other):
        raise ValueError("base and other must list the same variants")
    pairs = [(b, o) for b, o in zip(base, other) if b[1] > 0 and o[1] > 0]
    if not pairs:
        return (float("nan"), -1.0, 1.0)
    gb = np.asarray([b for b, _ in pairs], dtype=float)
    go = np.asarray([o for _, o in pairs], dtype=float)
    d, n_lo, n_hi = newcombe_diff_ci(int(gb[:, 0].sum()), int(gb[:, 1].sum()),
                                     int(go[:, 0].sum()), int(go[:, 1].sum()))
    if len(pairs) == 1:
        return (d, n_lo, n_hi)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(pairs), (n_boot, len(pairs)))
    stats = _boot_rates(gb, idx, rng) - _boot_rates(go, idx, rng)
    a = (1 - level) / 2
    lo, hi = np.quantile(stats, [a, 1 - a])
    return (d, float(min(lo, n_lo)), float(max(hi, n_hi)))
