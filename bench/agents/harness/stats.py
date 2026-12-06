"""Small, dependency-free statistics used by report.py."""

from __future__ import annotations

import math

Z95 = 1.959963984540054


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    @param successes Number of successes.
    @param n Number of trials.
    @param z Normal quantile (1.96 for 95 %).
    @returns (low, high); (nan, nan) when n == 0.
    """
    if n == 0:
        return math.nan, math.nan
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def newcombe_diff(s1: int, n1: int, s2: int, n2: int, z: float = Z95) -> tuple[float, float, float]:
    """Difference p2 - p1 with Newcombe's hybrid score interval (method 10).

    @param s1 Successes in group 1 (before).
    @param n1 Trials in group 1.
    @param s2 Successes in group 2 (after).
    @param n2 Trials in group 2.
    @param z Normal quantile.
    @returns (difference, low, high).
    """
    if n1 == 0 or n2 == 0:
        return math.nan, math.nan, math.nan
    p1, p2 = s1 / n1, s2 / n2
    l1, u1 = wilson(s1, n1, z)
    l2, u2 = wilson(s2, n2, z)
    diff = p2 - p1
    low = diff - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2)
    high = diff + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)
    return diff, low, high


def _log_comb(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided Fisher exact test p-value for the table [[a, b], [c, d]].

    Sums the probabilities of every table with the same margins that is no more
    likely than the observed one (same convention as scipy.stats.fisher_exact).

    @param a Group 1 successes.
    @param b Group 1 failures.
    @param c Group 2 successes.
    @param d Group 2 failures.
    @returns p-value in [0, 1]; 1.0 for an empty table.
    """
    n1, n2, k = a + b, c + d, a + c
    n = n1 + n2
    if n == 0:
        return 1.0
    lo, hi = max(0, k - n2), min(k, n1)
    denom = _log_comb(n, k)

    def prob(x: int) -> float:
        return math.exp(_log_comb(n1, x) + _log_comb(n2, k - x) - denom)

    observed = prob(a)
    total = sum(p for p in (prob(x) for x in range(lo, hi + 1)) if p <= observed * (1 + 1e-7))
    return min(1.0, total)
