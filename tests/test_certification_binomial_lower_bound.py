"""S2 binomial_lower_cp_v1: formula, publication, verdict and reconciliation tests (spec 7.1).

Evidence map. The independent evidence is the pure-``Fraction`` references in this file
(``ref_tail``, ``ref_grid``, ``ref_cut``), which recompute the exact tail and the canonical
six-decimal publication without the library's search. The library has no scipy dependency;
``GOLDEN`` pins values produced once by the scipy-seeded original (identity was verified
over n in 1..200 with every k, plus spot n up to 5000).

Set ``S2_EXHAUSTIVE=1`` to also run the large-n (300, 1000) every-k independent checks.
"""

from __future__ import annotations

import os
from fractions import Fraction as F
from itertools import product
from math import comb

import pytest

from traigent_schema.certification import binomial_lower_bound as m


def ref_tail(n, k, p):
    a, b = p.numerator, p.denominator
    return F(sum(comb(n, i) * a**i * (b - a) ** (n - i) for i in range(k, n + 1)), b**n)


def ref_grid(n, k, alpha):
    """Independent reference: largest j with tail(n,k,j/1e6) <= alpha, by bisection."""
    lo, hi = 0, 10**6 + 1
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if ref_tail(n, k, F(mid, 10**6)) <= alpha:
            lo = mid
        else:
            hi = mid
    return lo


def ref_cut(n, p, alpha):
    ans = n + 1
    for k in range(n, 0, -1):
        if ref_tail(n, k, p) <= alpha:
            ans = k
        else:
            break
    return ans


A05, A10 = F(1, 20), F(1, 10)


def test_method_id():
    assert m.METHOD_ID == "binomial_lower_cp_v1"


@pytest.mark.parametrize("n", [1, 2, 5, 10, 30, 100])
@pytest.mark.parametrize("alpha", [F(1, 100), A05, A10])
def test_quantile_estimate_is_close_to_exact_grid_value(n, alpha):
    # Seed-independent: the float estimate lands within a few grid steps of the exact answer.
    for k in range(1, n + 1):
        got = m.quantile_estimate(k, n, alpha)
        assert abs(got - ref_grid(n, k, alpha) / 1e6) < 1e-5
    assert m.quantile_estimate(0, n, alpha) == 0.0
    assert m.quantile_estimate(n, n, alpha) == pytest.approx(float(alpha) ** (1 / n), rel=1e-9)


def test_quantile_estimate_domain_errors():
    with pytest.raises(ValueError):
        m.quantile_estimate(1, 0, A05)
    with pytest.raises(ValueError):
        m.quantile_estimate(1, 5, F(1))
    with pytest.raises(ValueError):
        m.quantile_estimate(True, 5, A05)  # type: ignore[arg-type]


GOLDEN = {
    "bounds": {
        (1, 1, F(1, 20)): 50000,
        (0, 10, F(1, 20)): 0,
        (1, 10, F(1, 20)): 5116,
        (5, 10, F(1, 20)): 222441,
        (9, 10, F(1, 20)): 605836,
        (10, 10, F(1, 20)): 741134,
        (58, 59, F(1, 20)): 922102,
        (59, 59, F(1, 20)): 950492,
        (50, 100, F(1, 20)): 413621,
        (90, 100, F(1, 20)): 836282,
        (95, 100, F(1, 20)): 897746,
        (100, 100, F(1, 20)): 970486,
        (900, 1000, F(1, 20)): 883008,
        (990, 1000, F(1, 20)): 983096,
        (4500, 5000, F(1, 20)): 892747,
        (4990, 5000, F(1, 20)): 996609,
        (1, 1, F(1, 100)): 10000,
        (0, 10, F(1, 100)): 0,
        (1, 10, F(1, 100)): 1004,
        (5, 10, F(1, 100)): 150442,
        (9, 10, F(1, 100)): 495647,
        (10, 10, F(1, 100)): 630957,
        (58, 59, F(1, 100)): 892713,
        (59, 59, F(1, 100)): 924914,
        (50, 100, F(1, 100)): 380717,
        (90, 100, F(1, 100)): 808669,
        (95, 100, F(1, 100)): 874148,
        (100, 100, F(1, 100)): 954992,
        (900, 1000, F(1, 100)): 875814,
        (990, 1000, F(1, 100)): 979957,
        (4500, 5000, F(1, 100)): 889710,
        (4990, 5000, F(1, 100)): 995975,
        (1, 1, F(1, 10)): 100000,
        (0, 10, F(1, 10)): 0,
        (1, 10, F(1, 10)): 10480,
        (5, 10, F(1, 10)): 267318,
        (9, 10, F(1, 10)): 663152,
        (10, 10, F(1, 10)): 794328,
        (58, 59, F(1, 10)): 935666,
        (59, 59, F(1, 10)): 961724,
        (50, 100, F(1, 10)): 431416,
        (90, 100, F(1, 10)): 850117,
        (95, 100, F(1, 10)): 909228,
        (100, 100, F(1, 10)): 977237,
        (900, 1000, F(1, 10)): 886744,
        (990, 1000, F(1, 10)): 984635,
        (4500, 5000, F(1, 10)): 894346,
        (4990, 5000, F(1, 10)): 996920,
    },
    "n_min": {
        (F(19, 20), F(1, 20)): 59,
        (F(4, 5), F(1, 20)): 14,
        (F(3, 4), F(1, 20)): 11,
        (F(9, 10), F(1, 20)): 29,
        (F(1, 2), F(1, 20)): 5,
        (F(19, 20), F(1, 100)): 90,
        (F(4, 5), F(1, 100)): 21,
        (F(3, 4), F(1, 100)): 17,
        (F(9, 10), F(1, 100)): 44,
        (F(1, 2), F(1, 100)): 7,
    },
}


def test_golden_values_from_scipy_original():
    for (k, n, alpha), grid in GOLDEN["bounds"].items():
        assert m.compute_lower_bound(k, n, alpha).grid_numerator == grid
    for (t, alpha), nm in GOLDEN["n_min"].items():
        assert m.n_min(t, alpha) == nm


def test_n_zero_no_bound():
    assert m.compute_lower_bound(0, 0, A05) is None


def test_k_zero_is_zero_without_certificate():
    b = m.compute_lower_bound(0, 10, A05)
    assert b.lower_bound == "0.000000"
    assert b.certificate_at_published is None
    assert b.certificate_at_next is None


def test_k_equals_n_regression_exact_nine_tenths():
    b = m.compute_lower_bound(3, 3, F(729, 1000))
    assert b.lower_bound == "0.900000"
    assert b.certificate_at_published.holds
    assert not b.certificate_at_next.holds
    v = m.evaluate(3, 3, F(729, 1000), F(9, 10))
    assert v.exact_clearance is True
    assert v.policy_outcome == m.OUTCOME_MET


def test_alpha_k_n_are_not_floats_in_output():
    b = m.compute_lower_bound(5, 10, A05)
    assert b.alpha == "1/20"
    assert isinstance(b.n, int)
    assert isinstance(b.k, int)
    assert isinstance(b.lower_bound, str)
    assert isinstance(b.grid_numerator, int)
    with pytest.raises(m.BinomialInputError):
        m.compute_lower_bound(5, 10, 0.05)


@pytest.mark.parametrize("n", [1, 2, 5, 10, 30, 100])
@pytest.mark.parametrize("alpha", [F(1, 100), A05, A10, F(729, 1000)])
def test_publication_matches_independent_reference_and_certificates(n, alpha):
    for k in range(1, n + 1):
        b = m.compute_lower_bound(k, n, alpha)
        j = ref_grid(n, k, alpha)
        assert b.grid_numerator == j
        assert b.lower_bound == f"{j // 10**6}.{j % 10**6:06d}"
        assert ref_tail(n, k, F(j, 10**6)) <= alpha
        if j < 10**6:
            assert ref_tail(n, k, F(j + 1, 10**6)) > alpha
        assert b.certificate_at_published.holds
        assert b.certificate_at_next is None or not b.certificate_at_next.holds


def test_monotone_in_k_for_k_ge_1():
    js = [m.compute_lower_bound(k, 30, A05).grid_numerator for k in range(1, 31)]
    assert js == sorted(js)  # non-decreasing; ties between adjacent k are allowed


@pytest.mark.parametrize("bad", ["0", "1", "-1/2", "3/2", "1/1000000000001"])
def test_alpha_domain_refused(bad):
    with pytest.raises(m.NumericDomainRefused):
        m.compute_lower_bound(1, 5, bad)


def test_n_over_nmax_refused_and_evaluate_maps_to_code():
    with pytest.raises(m.NumericDomainRefused):
        m.compute_lower_bound(1, m.N_MAX + 1, A05)
    v = m.evaluate(1, m.N_MAX + 1, A05, F(1, 2))
    assert v.evidence_status == m.STATUS_NOT_ELIGIBLE
    assert v.refusal_code == m.REASON_NUMERIC_DOMAIN
    assert v.bound is None


def test_tiny_alpha_in_domain_supported():
    b = m.compute_lower_bound(10, 10, F(1, 10**9))
    assert b.certificate_at_published.holds
    assert not b.certificate_at_next.holds


def test_malformed_counts():
    for k, n in [(-1, 3), (4, 3), (True, 3), (1.0, 3)]:
        with pytest.raises(m.BinomialInputError):
            m.compute_lower_bound(k, n, A05)


# --- duality ---------------------------------------------------------------------


@pytest.mark.parametrize("n", [1, 3, 10, 29, 40])
@pytest.mark.parametrize("alpha", [A05, A10])
@pytest.mark.parametrize("t", [F(1, 2), F(4, 5), F(9, 10), F(19, 20), F(333333, 1000000)])
def test_duality_met_equals_tail_test(n, alpha, t):
    for k in range(1, n + 1):
        exact = ref_tail(n, k, t) <= alpha
        assert m.exact_clearance(k, n, t, alpha) is exact


def _ref_n_min(t, alpha):
    n = 1
    while t**n > alpha:
        n += 1
    return n


@pytest.mark.parametrize("n", [1, 3, 10, 29, 40])
@pytest.mark.parametrize("alpha", [A05, A10])
@pytest.mark.parametrize("t", [F(1, 2), F(4, 5), F(9, 10), F(19, 20), F(333333, 1000000)])
def test_duality_policy_outcome_precedence(n, alpha, t):
    nm = _ref_n_min(t, alpha)
    for k in range(0, n + 1):
        v = m.evaluate(k, n, alpha, t)
        assert v.evidence_status == m.STATUS_BOUND_COMPUTED
        assert v.n_min == nm
        if n < nm:
            expected = m.OUTCOME_INSUFFICIENT_FOR_POLICY
        elif k >= 1 and ref_tail(n, k, t) <= alpha:
            expected = m.OUTCOME_MET
        else:
            expected = m.OUTCOME_NOT_MET
        assert v.policy_outcome == expected, (k, n, t, alpha)


def test_exact_clearance_k0():
    assert m.exact_clearance(0, 10, 0, A05) is True
    assert m.exact_clearance(0, 10, F(1, 10), A05) is False
    assert m.exact_clearance(0, 0, 0, A05) is False


# --- n_min ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "alpha,t,expected",
    [
        (A05, F(4, 5), 14),
        (A05, F(9, 10), 29),
        (A05, F(19, 20), 59),
        (A10, F(4, 5), 11),
        (A10, F(9, 10), 22),
        (A10, F(19, 20), 45),
    ],
)
def test_n_min_reviewer_values(alpha, t, expected):
    assert m.n_min(t, alpha) == expected
    assert t**expected <= alpha < t ** (expected - 1)


def test_n_min_edges():
    assert m.n_min(0, A05) == 1
    with pytest.raises(m.BinomialInputError):
        m.n_min(1, A05)
    with pytest.raises(m.NumericDomainRefused):
        m.n_min(F(999999, 1000000), F(1, 10**9))


def test_n_min_cap_boundary_5000_5001_5002():
    t = F(999, 1000)
    a5000 = F(3, 446)  # t**5000 <= 3/446 < t**4999, found by search; exact check below
    assert t**5000 <= a5000 < t**4999
    assert m.n_min(t, a5000) == m.N_MAX == 5000
    for tt, aa in [(t, F(10, 1489)), (t, F(1, 149))]:  # exact minima 5001 and 5002
        assert tt**5001 <= aa < tt**5000 or tt**5002 <= aa < tt**5001
        assert tt**m.N_MAX > aa
        with pytest.raises(m.NumericDomainRefused):
            m.n_min(tt, aa)
    assert t**5001 <= F(10, 1489) < t**5000
    assert t**5002 <= F(1, 149) < t**5001


def test_evaluate_refuses_when_n_min_exceeds_cap():
    for aa in (F(10, 1489), F(1, 149)):
        v = m.evaluate(10, 100, aa, F(999, 1000))
        assert v.evidence_status == m.STATUS_NOT_ELIGIBLE
        assert v.refusal_code == m.REASON_NUMERIC_DOMAIN
        assert v.policy_outcome is None
    v = m.evaluate(10, 100, F(3, 446), F(999, 1000))
    assert v.evidence_status == m.STATUS_BOUND_COMPUTED
    assert v.n_min == 5000


# --- verdict fixtures (5.8) -------------------------------------------------------


def test_n_min_boundary():
    nm = m.n_min(F(9, 10), A05)
    assert (
        m.evaluate(nm - 1, nm - 1, A05, F(9, 10)).policy_outcome
        == m.OUTCOME_INSUFFICIENT_FOR_POLICY
    )
    assert m.evaluate(nm, nm, A05, F(9, 10)).policy_outcome == m.OUTCOME_MET


def test_threshold_equality_is_met():
    # k=n=nm with t^nm == alpha exactly: t = 1/2, alpha = 1/8, n_min 3
    v = m.evaluate(3, 3, F(1, 8), F(1, 2))
    assert v.policy_outcome == m.OUTCOME_MET
    assert v.n_min == 3


def test_k0_t0_met_vacuous():
    v = m.evaluate(0, 5, A05, 0)
    assert v.policy_outcome == m.OUTCOME_MET
    assert v.vacuous


def test_k0_t_pos_n_ge_nmin_not_met():
    v = m.evaluate(0, 29, A05, F(9, 10))
    assert v.policy_outcome == m.OUTCOME_NOT_MET
    assert v.exact_clearance is False


def test_k0_t_pos_n_lt_nmin_insufficient_for_policy():
    v = m.evaluate(0, 1, A05, F(9, 10))
    assert v.policy_outcome == m.OUTCOME_INSUFFICIENT_FOR_POLICY
    assert v.n_min == 29
    assert v.evidence_status == m.STATUS_BOUND_COMPUTED


def test_n1_k1_valid_bound_cannot_clear():
    v = m.evaluate(1, 1, A05, F(9, 10))
    assert v.bound.lower_bound == "0.050000"
    assert v.policy_outcome == m.OUTCOME_INSUFFICIENT_FOR_POLICY


def test_n0_precedence_and_no_bound():
    v = m.evaluate(0, 0, A05, F(9, 10))
    assert v.evidence_status == m.STATUS_INSUFFICIENT_EVIDENCE
    assert v.policy_outcome is None
    assert v.bound is None


def test_ineligible_beats_everything():
    el = m.assess_eligibility(item_independence="unknown")
    for args in [(0, 0), (5, 10), (10, 10)]:
        v = m.evaluate(*args, A05, F(1, 2), eligibility=el)
        assert v.evidence_status == m.STATUS_NOT_ELIGIBLE
        assert v.bound is None
        assert v.policy_outcome is None
        assert v.refusal_code == m.REASON_NOT_IID_ATTESTED


def test_t_equals_one_rejected():
    v = m.evaluate(10, 10, A05, 1)
    assert v.evidence_status == m.STATUS_NOT_ELIGIBLE
    assert v.refusal_code == m.REASON_POLICY_UNREACHABLE
    assert v.bound is None


def test_no_threshold_gives_bound_only():
    v = m.evaluate(7, 10, A05)
    assert v.evidence_status == m.STATUS_BOUND_COMPUTED
    assert v.policy_outcome is None


def test_decided_by_exact_test_when_published_below_threshold():
    # Off-grid threshold between the published grid value and the true quantile:
    # MET with printed L < t.
    n, k, alpha = 40, 33, A05
    j = m.compute_lower_bound(k, n, alpha).grid_numerator
    t = next(
        F(10 * j + i, 10**7)
        for i in range(9, 0, -1)
        if ref_tail(n, k, F(10 * j + i, 10**7)) <= alpha
    )
    v = m.evaluate(k, n, alpha, t)
    assert v.exact_clearance is True
    assert v.policy_outcome == m.OUTCOME_MET
    assert F(v.bound.grid_numerator, 10**6) < t
    assert v.published_below_threshold
    assert v.decided_by_exact_test


def test_retrospective_label_is_field_only():
    a = m.evaluate(20, 29, A05, F(9, 10), threshold_timing=m.TIMING_RETROSPECTIVE)
    b = m.evaluate(20, 29, A05, F(9, 10))
    assert a.threshold_timing == "retrospective"
    assert b.threshold_timing == "prospective"
    assert a.policy_outcome == b.policy_outcome
    assert a.bound == b.bound
    with pytest.raises(m.BinomialInputError):
        m.evaluate(1, 2, A05, F(1, 2), threshold_timing="whenever")


# --- eligibility ------------------------------------------------------------------

ELIG_FIXTURES = {
    m.REASON_ELIGIBLE: {"item_independence": "iid_attested"},
    m.REASON_NOT_IID_ATTESTED: {"item_independence": "unknown"},
    m.REASON_CLUSTERED_DECLARED: {"item_independence": "clustered"},
    m.REASON_DUPLICATE_ITEMS: {
        "item_independence": "iid_attested",
        "duplicate_items_detected": True,
    },
    m.REASON_SELECTION_OVERLAP: {
        "item_independence": "iid_attested",
        "selection_overlap_detected": True,
    },
    m.REASON_ABSTENTION_EXCLUDED: {
        "item_independence": "iid_attested",
        "abstention_treatment": "excluded_from_denominator",
    },
    m.REASON_INCOMPLETE_EXECUTION: {
        "item_independence": "iid_attested",
        "incomplete_execution": True,
    },
    m.REASON_DENOMINATOR_MISMATCH: {
        "item_independence": "iid_attested",
        "denominator_mismatch": True,
    },
    m.REASON_HOLDOUT_REUSE: {
        "item_independence": "iid_attested",
        "holdout_reuse_unsupported": True,
    },
    m.REASON_NUMERIC_DOMAIN: {"item_independence": "iid_attested", "numeric_domain_refused": True},
}


def test_every_reason_code_has_fixture():
    assert set(ELIG_FIXTURES) == m.ELIGIBILITY_REASON_CODES


@pytest.mark.parametrize("code", sorted(ELIG_FIXTURES))
def test_eligibility_codes_and_no_bound_when_ineligible(code):
    el = m.assess_eligibility(**ELIG_FIXTURES[code])
    assert el.reason_code == code
    assert el.eligible == (code == m.REASON_ELIGIBLE)
    v = m.evaluate(9, 10, A05, F(1, 2), eligibility=el)
    assert (v.bound is not None) == el.eligible
    if not el.eligible:
        assert v.evidence_status == m.STATUS_NOT_ELIGIBLE
        assert v.policy_outcome is None


def test_cluster_key_with_big_cluster_and_not_performed_checks():
    el = m.assess_eligibility(
        item_independence="iid_attested", cluster_key_has_multi_item_cluster=True
    )
    assert el.reason_code == m.REASON_CLUSTERED_DECLARED
    ok = m.assess_eligibility(item_independence="iid_attested")
    assert ok.eligible
    assert set(ok.checks_not_performed) == {"duplicate_items", "selection_overlap"}


# --- denominator reconciliation (3.2) ---------------------------------------------


def test_ninety_favourable_of_hundred_frozen_gives_n_100():
    ids = [f"i{x}" for x in range(100)]
    res = [(i, True) for i in ids[:90]]
    r = m.reconcile_denominator(ids, res)
    assert r.ok
    assert r.n == 100
    assert r.k == 90
    assert len(r.missing_ids) == 10


def test_failures_timeouts_abstentions_stay_in_n():
    ids = ["a", "b", "c", "d"]
    r = m.reconcile_denominator(ids, {"a": True, "b": False, "c": None, "d": None})
    assert r.ok
    assert (r.n, r.k) == (4, 1)


def test_duplicates_and_extras_are_mismatch_under_both_policies():
    for pol in (m.MISSING_COUNT_AS_FAILURE, m.MISSING_REFUSE_INCOMPLETE):
        r = m.reconcile_denominator(
            ["a", "b"], [("a", True), ("a", True), ("b", True)], missing_row_policy=pol
        )
        assert r.reason_code == m.REASON_DENOMINATOR_MISMATCH
        assert r.duplicate_ids == ("a",)
        r = m.reconcile_denominator(
            ["a", "b"], [("a", True), ("b", True), ("z", True)], missing_row_policy=pol
        )
        assert r.reason_code == m.REASON_DENOMINATOR_MISMATCH
        assert r.extra_ids == ("z",)
    r = m.reconcile_denominator(["a", "a"], [("a", True)])
    assert r.reason_code == m.REASON_DENOMINATOR_MISMATCH


def test_refuse_incomplete_on_missing():
    r = m.reconcile_denominator(
        ["a", "b"], [("a", True)], missing_row_policy=m.MISSING_REFUSE_INCOMPLETE
    )
    assert r.reason_code == m.REASON_INCOMPLETE_EXECUTION
    assert r.n is None
    # duplicates win over missing
    r = m.reconcile_denominator(
        ["a", "b"], [("a", True), ("a", False)], missing_row_policy=m.MISSING_REFUSE_INCOMPLETE
    )
    assert r.reason_code == m.REASON_DENOMINATOR_MISMATCH


def test_reconcile_input_validation():
    with pytest.raises(m.BinomialInputError):
        m.reconcile_denominator(["a"], [("a", "yes")])
    with pytest.raises(m.BinomialInputError):
        m.reconcile_denominator(["a"], [], missing_row_policy="other")


# --- power helper (5.7) -----------------------------------------------------------


@pytest.mark.parametrize(
    "t,p,n",
    [
        (F(4, 5), F(9, 10), 82),
        (F(9, 10), F(19, 20), 179),
        (F(9, 10), F(97, 100), 76),
        (F(19, 20), F(49, 50), 234),
    ],
)
def test_power_helper_reviewer_values(t, p, n):
    assert m.smallest_n_attaining_power(t, A05, p) == n
    assert m.power_at(n, t, A05, p) >= F(4, 5)


def test_power_threshold_zero_includes_k0():
    assert m.power_at(1, 0, A05, F(1, 2)) == 1
    assert m.power_at(5, 0, A05, 0) == 1
    assert m.power_at(0, 0, A05, F(1, 2)) == 0  # n = 0: no inference
    assert m.smallest_n_attaining_power(0, A05, 0) == 1


def test_power_target_exact_rational_only():
    args = (F(1, 100), A05, F(4, 5))
    assert m.smallest_n_attaining_power(*args, F(4, 5), n_cap=3) == 1
    assert m.smallest_n_attaining_power(*args, "4/5", n_cap=3) == 1
    for bad in (0.8, True):
        with pytest.raises(m.BinomialInputError):
            m.smallest_n_attaining_power(*args, bad, n_cap=3)
    with pytest.raises(m.NumericDomainRefused):
        m.smallest_n_attaining_power(*args, F(3, 2), n_cap=3)


def test_power_not_monotone():
    p82 = m.power_at(82, F(4, 5), A05, F(9, 10))
    p83 = m.power_at(83, F(4, 5), A05, F(9, 10))
    assert round(float(p82), 6) == 0.805706
    assert round(float(p83), 6) == 0.794849
    assert p83 < F(4, 5) <= p82


# --- 7.2 exact iid enumeration over the 98-cell grid ------------------------------

NS = [10, 20, 30, 50, 100, 300, 1000]
PS = [F(x) for x in (".5", ".7", ".8", ".9", ".95", ".98", ".99")]


def _exact_coverage_ok(n, alpha, p, grid_at):
    a, b = p.numerator, p.denominator
    total = sum(
        comb(n, k) * a**k * (b - a) ** (n - k) for k in range(n + 1) if F(grid_at(k), 10**6) <= p
    )
    need = (alpha.denominator - alpha.numerator) * b**n  # coverage >= 1 - alpha, zero tolerance
    return total * alpha.denominator >= need, F(total, b**n) - (1 - alpha)


def _boundary_grid(n, alpha, p):
    """Grid lookup using the ACTUAL publication but only around the boundary: the published L is
    non-decreasing in k (tested above), so {k : L(k) <= p} is a prefix. Find it by bisection
    over k; every other k is classified by monotonicity from the two neighbours checked."""
    cache = {0: 0}

    def pub(k):
        if k not in cache:
            cache[k] = m.compute_lower_bound(k, n, alpha).grid_numerator
        return cache[k]

    lo, hi = 0, n + 1  # pub(lo) <= p < pub(hi); pub(n+1) treated as +inf
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if F(pub(mid), 10**6) <= p:
            lo = mid
        else:
            hi = mid
    assert F(pub(lo), 10**6) <= p
    assert hi == n + 1 or F(pub(hi), 10**6) > p
    # k < lo: included by monotonicity (0 <= p stands in for its value);
    # k == lo, hi: published; k > hi: excluded
    return lambda k: 0 if k < lo else (pub(k) if k in (lo, hi) else 10**6 + 1)


def test_iid_exact_coverage_grid_with_actual_publication():
    """Spec 7.2 iid part: all 98 cells, exact integer enumeration, zero tolerance."""
    cells, smallest = 0, None
    for n, alpha, p in product(NS, [A05, A10], PS):
        ok, excess = _exact_coverage_ok(n, alpha, p, _boundary_grid(n, alpha, p))
        assert ok, (n, p, alpha)
        if (n, p, alpha) == (30, F(1, 2), A05):
            smallest = excess
        cells += 1
    assert cells == 98
    assert float(smallest) == pytest.approx(0.000631427, abs=1e-8)


@pytest.mark.parametrize("n", [10, 20, 30, 50, 100])
def test_iid_exact_coverage_every_k_published(n):
    """Same grid, publishing EVERY k (no monotonicity shortcut), for the small/medium n."""
    for alpha in (A05, A10):
        grid = [0] + [m.compute_lower_bound(k, n, alpha).grid_numerator for k in range(1, n + 1)]
        for p in PS:
            assert _exact_coverage_ok(n, alpha, p, grid.__getitem__)[0], (n, p, alpha)


@pytest.mark.skipif(os.environ.get("S2_EXHAUSTIVE") != "1", reason="set S2_EXHAUSTIVE=1: ~100 s")
@pytest.mark.parametrize("n", [300, 1000])
def test_iid_exact_coverage_every_k_published_large_n(n):
    test_iid_exact_coverage_every_k_published(n)


@pytest.mark.skipif(os.environ.get("S2_EXHAUSTIVE") != "1", reason="set S2_EXHAUSTIVE=1")
@pytest.mark.parametrize("n", [300, 1000])
@pytest.mark.parametrize("alpha", [A05, A10])
def test_large_n_every_k_published_and_next_point_independent(n, alpha):
    """Every k: the published value satisfies the certificate, the next grid point fails
    (independent Fraction reference, no scipy, no library search)."""
    for k in range(1, n + 1):
        j = m.compute_lower_bound(k, n, alpha).grid_numerator
        assert ref_tail(n, k, F(j, 10**6)) <= alpha, (n, k)
        if j < 10**6:
            assert ref_tail(n, k, F(j + 1, 10**6)) > alpha, (n, k)
