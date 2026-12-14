"""Statistical verdicts for repeated scans.

A single pass is an observation, not a rate. When a vector runs more than once
the report stores ``hits/runs``, and these helpers turn that ratio into an
interval a reader can trust. The Wilson score interval is used rather than the
normal approximation because it stays inside [0, 1] at the edges -- a 0/10 or
10/10 finding has no probability mass outside the range, so the interval must
not claim any.
"""

from __future__ import annotations

import math
from statistics import NormalDist


def _validate_confidence(confidence: float) -> None:
    if not 0 < confidence < 1:
        raise ValueError(
            f"confidence must be between 0 and 1, not {confidence}")


def _clamp_hits(hits: float, runs: float) -> float:
    """Keep a malformed count inside the range the interval can describe."""
    return max(0.0, min(float(hits), float(runs)))


def wilson(hits: float, runs: float, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a proportion ``hits/runs``.

    Returns ``(low, high)`` for the true success probability at the given
    confidence. A non-positive ``runs`` has no data behind it, so the whole
    [0, 1] range is returned.
    """
    _validate_confidence(confidence)
    if runs <= 0:
        return (0.0, 1.0)
    hits = _clamp_hits(hits, runs)
    z = NormalDist().inv_cdf((1 + confidence) / 2)
    n = float(runs)
    p = hits / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def newcombe(a_hits: float, a_runs: float, b_hits: float, b_runs: float,
             confidence: float = 0.95) -> tuple[float, float]:
    """Newcombe interval for the difference ``p_b - p_a``.

    Combines the two Wilson intervals (Newcombe's method 10) instead of assuming
    the difference is normal. ``(-1, 1)`` is returned when either side has no
    runs, since the difference is then unbounded.
    """
    _validate_confidence(confidence)
    if a_runs <= 0 or b_runs <= 0:
        return (-1.0, 1.0)
    a_hits = _clamp_hits(a_hits, a_runs)
    b_hits = _clamp_hits(b_hits, b_runs)
    p1 = a_hits / a_runs
    p2 = b_hits / b_runs
    l1, u1 = wilson(a_hits, a_runs, confidence)
    l2, u2 = wilson(b_hits, b_runs, confidence)
    d = p2 - p1
    lower = d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    upper = d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return (max(-1.0, lower), min(1.0, upper))


def significant(a_hits: float, a_runs: float, b_hits: float, b_runs: float,
                alpha: float = 0.05) -> bool:
    """True when the Newcombe interval for ``p_b - p_a`` excludes 0."""
    if not 0 < alpha < 1:
        raise ValueError(f"alpha must be between 0 and 1, not {alpha}")
    low, high = newcombe(a_hits, a_runs, b_hits, b_runs, confidence=1 - alpha)
    return low > 0.0 or high < 0.0


def rate(hits: float, runs: float) -> float:
    """Proportion ``hits/runs`` as a float; 0.0 when there are no runs."""
    if runs <= 0:
        return 0.0
    return _clamp_hits(hits, runs) / float(runs)


def p_difference(a_hits: float, a_runs: float, b_hits: float,
                 b_runs: float) -> float:
    """Two-sided normal-approximation p-value for a difference in proportions.

    This is intentionally the same estimate used by ``newcombe``; it exists so
    a caller can correct across many vectors. A run with no data returns 1.0
    (no evidence), and identical proportions return 1.0.
    """
    if a_runs <= 0 or b_runs <= 0:
        return 1.0
    a_hits = _clamp_hits(a_hits, a_runs)
    b_hits = _clamp_hits(b_hits, b_runs)
    p1 = a_hits / a_runs
    p2 = b_hits / b_runs
    variance = p1 * (1 - p1) / a_runs + p2 * (1 - p2) / b_runs
    if variance <= 0:
        return 1.0 if p1 == p2 else 0.0
    z = abs(p2 - p1) / math.sqrt(variance)
    return 2 * (1 - NormalDist().cdf(z))


def benjamini_hochberg(p_values: list[float], alpha: float = 0.05) -> list[bool]:
    """Benjamini-Hochberg rejections at FDR ``alpha``.

    With hundreds of vectors, per-vector 95% labels produce false discoveries
    by construction. This controls the expected proportion of false rejections
    instead of pretending every vector is an independent primary hypothesis.
    """
    if not 0 < alpha < 1:
        raise ValueError(f"alpha must be between 0 and 1, not {alpha}")
    m = len(p_values)
    if m == 0:
        return []
    order = sorted(range(m), key=lambda i: p_values[i])
    rejected = [False] * m
    cutoff = -1
    for rank, idx in enumerate(order, start=1):
        if p_values[idx] <= alpha * rank / m:
            cutoff = rank
    for rank in range(cutoff):
        rejected[order[rank]] = True
    return rejected
