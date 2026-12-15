"""Wilson/Newcombe intervals for repeated scans.

The numbers are known values for the standard 95% interval, checked here so a
change in ``stats`` cannot quietly move every reported rate.
"""

import pytest

from lrtf import stats


# --- wilson ----------------------------------------------------------------

def test_wilson_zero_of_ten():
    low, high = stats.wilson(0, 10)
    assert low == 0.0
    assert high == pytest.approx(0.27753279986288903)


def test_wilson_ten_of_ten():
    low, high = stats.wilson(10, 10)
    assert low == pytest.approx(0.7224672001371109)
    assert high == 1.0


def test_wilson_five_of_ten():
    low, high = stats.wilson(5, 10)
    assert low == pytest.approx(0.23659309051256405)
    assert high == pytest.approx(0.763406909487436)


def test_wilson_no_runs_returns_the_whole_range():
    assert stats.wilson(0, 0) == (0.0, 1.0)
    assert stats.wilson(3, -1) == (0.0, 1.0)


def test_wilson_clamps_hits_into_range():
    low, high = stats.wilson(12, 10)
    assert low == pytest.approx(0.7224672001371109)
    assert high == 1.0
    low, high = stats.wilson(-2, 10)
    assert low == 0.0
    assert high == pytest.approx(0.27753279986288903)


def test_higher_confidence_is_wider():
    low95, high95 = stats.wilson(5, 10, 0.95)
    low99, high99 = stats.wilson(5, 10, 0.99)
    assert low99 < low95
    assert high99 > high95


# --- newcombe --------------------------------------------------------------

def test_newcombe_one_of_ten_vs_nine_of_ten_is_significant():
    low, high = stats.newcombe(1, 10, 9, 10)
    assert low == pytest.approx(0.6838594267656143)
    assert high == 1.0
    assert stats.significant(1, 10, 9, 10)


def test_newcombe_five_of_ten_vs_six_of_ten_is_not_significant():
    low, high = stats.newcombe(5, 10, 6, 10)
    assert low < 0 < high
    assert not stats.significant(5, 10, 6, 10)


def test_newcombe_without_runs_is_unbounded():
    assert stats.newcombe(0, 0, 1, 10) == (-1.0, 1.0)
    assert stats.newcombe(1, 10, 0, 0) == (-1.0, 1.0)


def test_newcombe_clamps_to_the_difference_range():
    low, high = stats.newcombe(0, 1000, 1000, 1000)
    assert -1.0 <= low <= high <= 1.0


# --- rate ------------------------------------------------------------------

def test_rate_is_a_proportion():
    assert stats.rate(2, 4) == 0.5
    assert stats.rate(0, 10) == 0.0
    assert stats.rate(10, 10) == 1.0


def test_rate_without_runs_is_zero():
    assert stats.rate(3, 0) == 0.0


# --- validation ------------------------------------------------------------

@pytest.mark.parametrize("confidence", [0.0, 1.0, -0.5, 1.5])
def test_wilson_rejects_an_invalid_confidence(confidence):
    with pytest.raises(ValueError):
        stats.wilson(1, 10, confidence)


@pytest.mark.parametrize("confidence", [0.0, 1.0, -0.5, 1.5])
def test_newcombe_rejects_an_invalid_confidence(confidence):
    with pytest.raises(ValueError):
        stats.newcombe(1, 10, 2, 10, confidence)


@pytest.mark.parametrize("alpha", [0.0, 1.0, -0.5, 1.5])
def test_significant_rejects_an_invalid_alpha(alpha):
    with pytest.raises(ValueError):
        stats.significant(1, 10, 2, 10, alpha)


# --- multiple comparisons ------------------------------------------------

def test_p_difference_is_small_for_a_large_shift_and_one_for_identical():
    assert stats.p_difference(1, 10, 9, 10) < 0.001
    assert stats.p_difference(5, 10, 5, 10) == 1.0
    assert stats.p_difference(0, 0, 1, 10) == 1.0


def test_benjamini_hochberg_rejects_only_the_clear_signal():
    # m=6: only the first rank clears alpha*rank/m; later p=0.04 values do not
    # lift the cutoff, unlike a naive per-vector 0.05 test.
    rejected = stats.benjamini_hochberg(
        [0.001, 0.06, 0.06, 0.06, 0.06, 0.06, 0.06, 0.06], alpha=0.05)
    assert rejected == [True, False, False, False, False, False, False, False]


def test_benjamini_hochberg_handles_empty_and_invalid_alpha():
    assert stats.benjamini_hochberg([]) == []
    with pytest.raises(ValueError):
        stats.benjamini_hochberg([0.1], alpha=0)


# --- Beta-Binomial / empirical Bayes -------------------------------------

def test_beta_interval_is_inside_zero_one_and_wider_for_higher_confidence():
    low, high = stats.beta_interval(5, 10)
    assert 0.0 < low < 0.5 < high < 1.0
    low99, high99 = stats.beta_interval(5, 10, 0.99)
    assert low99 < low and high99 > high
    zero_low, zero_high = stats.beta_interval(0, 10)
    assert 0.0 <= zero_low < zero_high < 0.5


def test_empirical_bayes_falls_back_and_returns_positive_parameters():
    assert stats.empirical_bayes([]) == (1.0, 1.0)
    assert stats.empirical_bayes([(0, 5), (0, 5)]) == (1.0, 1.0)
    alpha, beta = stats.empirical_bayes([(1, 5), (2, 5), (0, 5)])
    assert alpha > 0 and beta > 0


def test_beta_quantile_edges_and_invalid_parameters():
    assert stats.beta_ppf(0.0, 2, 3) == 0.0
    assert stats.beta_ppf(1.0, 2, 3) == 1.0
    with pytest.raises(ValueError):
        stats.beta_ppf(0.5, 0, 3)
    with pytest.raises(ValueError):
        stats.beta_interval(1, 10, prior=(0, 1))
