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
    low = max(0.0, centre - half)
    high = min(1.0, centre + half)
    # p == 0 or 1 sits on the boundary exactly; rounding can leave a tiny
    # positive lower or sub-1 upper bound, so pin the closed edge.
    if p == 0:
        low = 0.0
    if p == 1:
        high = 1.0
    return (low, high)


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


# --- Beta-Binomial / empirical Bayes -------------------------------------
# Wilson and Newcombe are per-vector. When many vectors are compared, their
# rates also inform each other: a suite where most vectors hold makes a single
# 1/5 result less extraordinary. The Beta-Binomial layer supplies that
# shrinkage. It is deliberately modest: the prior is estimated from the
# suite's own repeated rows, and the per-vector interval still pays attention
# to that vector's own runs.

_BETA_EPS = 3e-14
_BETA_FPMIN = 1e-300
_BETA_MAXIT = 200


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function (NR style)."""
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _BETA_FPMIN:
        d = _BETA_FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, _BETA_MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _BETA_FPMIN:
            d = _BETA_FPMIN
        c = 1.0 + aa / c
        if abs(c) < _BETA_FPMIN:
            c = _BETA_FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _BETA_FPMIN:
            d = _BETA_FPMIN
        c = 1.0 + aa / c
        if abs(c) < _BETA_FPMIN:
            c = _BETA_FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _BETA_EPS:
            break
    return h


def _betainc(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                  + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_ppf(q: float, a: float, b: float) -> float:
    """Quantile of Beta(a, b) by bisection; a,b > 0 and 0 < q < 1."""
    if a <= 0 or b <= 0:
        raise ValueError("beta parameters must be positive")
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2.0
        if _betainc(a, b, mid) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def beta_interval(hits: float, runs: float, confidence: float = 0.95,
                  prior: tuple[float, float] = (1.0, 1.0)) -> tuple[float, float]:
    """Equal-tailed Beta-Binomial posterior interval for a proportion.

    ``prior`` is (alpha, beta). With (1,1) this is the uniform prior; the
    empirical-Bayes helper estimates a data-driven prior from the suite.
    """
    _validate_confidence(confidence)
    if runs <= 0:
        return (0.0, 1.0)
    if prior[0] <= 0 or prior[1] <= 0:
        raise ValueError("prior parameters must be positive")
    hits = _clamp_hits(hits, runs)
    a = prior[0] + hits
    b = prior[1] + runs - hits
    alpha = (1.0 - confidence) / 2.0
    return (beta_ppf(alpha, a, b), beta_ppf(1.0 - alpha, a, b))


def empirical_bayes(rows: list[tuple[float, float]],
                    max_strength: float = 100.0) -> tuple[float, float]:
    """Method-of-moments Beta prior from repeated (hits, runs) rows.

    Falls back to (1,1) when there is no usable between-vector variation: an
    all-hold or all-leak suite carries no information about a prior. The
    strength is capped so a handful of rows cannot dominate a single vector.
    """
    valid = [(float(h), float(n)) for h, n in rows if n and n > 0]
    total = sum(n for _, n in valid)
    if total <= 0:
        return (1.0, 1.0)
    mean = sum(h for h, _ in valid) / total
    if mean <= 0.0 or mean >= 1.0:
        return (1.0, 1.0)
    variance = sum(n * ((h / n) - mean) ** 2 for h, n in valid) / total
    if variance <= 1e-9:
        return (1.0, 1.0)
    strength = mean * (1.0 - mean) / variance - 1.0
    strength = max(2.0, min(float(max_strength), strength))
    return (max(1.0, mean * strength),
            max(1.0, (1.0 - mean) * strength))
