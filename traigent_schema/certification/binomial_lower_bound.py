"""S2 exact one-sided binomial (Clopper-Pearson) lower bound: ``binomial_lower_cp_v1``.

Shared home of the exact binomial lower-bound library, importable by the Backend, the
SDK and the software factory. Pure stdlib (no scipy, no numpy). It implements the
statistical core of spec S2 v2 (sections 3, 4, 5, 3.2 reconciliation, and the
5.7 power helper) as pure functions over ints and ``fractions.Fraction``.

Design commitments (spec section references in brackets):

* ``alpha``, ``t``, ``k`` and ``n`` are exact ints/rationals and are never
  floats in any output [3.6a]. Floats are refused at the boundary.
* A stdlib float bisection on the binomial tail (``quantile_estimate``) is
  ONLY a starting estimate for the grid search [3.6]. The published value is
  the largest six-decimal rational ``j / 10**6`` that satisfies the exact tail
  certificate, and the next grid point is certified to fail [3.6, 3.7]; the
  result is therefore independent of the seed.
* Verdicts are decided by the exact Fraction test, never by comparing the
  printed (floored) bound to the threshold [5.2].
* Out-of-domain inputs and resource-bound violations are refused explicitly
  with ``NUMERIC_DOMAIN_REFUSED``; they never become INSUFFICIENT and never
  fall back to floats [3.1].
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Final

METHOD_ID: Final = "binomial_lower_cp_v1"

#: Resource / numeric domain (spec 3.1). Recorded in the method field at wiring time.
N_MAX: Final = 5000
RATIONAL_COMPONENT_MAX: Final = 10**12
GRID_DENOMINATOR: Final = 10**6

# --- closed code vocabularies -------------------------------------------------

REASON_ELIGIBLE: Final = "ELIGIBLE"
REASON_NOT_IID_ATTESTED: Final = "NOT_IID_ATTESTED"
REASON_CLUSTERED_DECLARED: Final = "CLUSTERED_DECLARED"
REASON_DUPLICATE_ITEMS: Final = "DUPLICATE_ITEMS_DETECTED"
REASON_SELECTION_OVERLAP: Final = "SELECTION_OVERLAP_DETECTED"
REASON_ABSTENTION_EXCLUDED: Final = "ABSTENTION_EXCLUDED_POLICY"
REASON_INCOMPLETE_EXECUTION: Final = "INCOMPLETE_EXECUTION"
REASON_DENOMINATOR_MISMATCH: Final = "DENOMINATOR_MISMATCH"
REASON_HOLDOUT_REUSE: Final = "HOLDOUT_REUSE_UNSUPPORTED"
REASON_NUMERIC_DOMAIN: Final = "NUMERIC_DOMAIN_REFUSED"
#: Declaration-time refusal for t = 1 (5.1). Not in the 4.4 list; it is a policy refusal.
REASON_POLICY_UNREACHABLE: Final = "POLICY_UNREACHABLE"

ELIGIBILITY_REASON_CODES: Final = frozenset(
    {
        REASON_ELIGIBLE,
        REASON_NOT_IID_ATTESTED,
        REASON_CLUSTERED_DECLARED,
        REASON_DUPLICATE_ITEMS,
        REASON_SELECTION_OVERLAP,
        REASON_ABSTENTION_EXCLUDED,
        REASON_INCOMPLETE_EXECUTION,
        REASON_DENOMINATOR_MISMATCH,
        REASON_HOLDOUT_REUSE,
        REASON_NUMERIC_DOMAIN,
    }
)

INDEPENDENCE_IID: Final = "iid_attested"
INDEPENDENCE_CLUSTERED: Final = "clustered"
INDEPENDENCE_UNKNOWN: Final = "unknown"

ABSTENTION_COUNT_AS_FAILURE: Final = "count_as_failure"
ABSTENTION_EXCLUDED: Final = "excluded_from_denominator"

MISSING_COUNT_AS_FAILURE: Final = "count_missing_as_failure"
MISSING_REFUSE_INCOMPLETE: Final = "refuse_incomplete"

STATUS_NOT_ELIGIBLE: Final = "NOT_ELIGIBLE"
STATUS_INSUFFICIENT_EVIDENCE: Final = "INSUFFICIENT_EVIDENCE"
STATUS_BOUND_COMPUTED: Final = "BOUND_COMPUTED"

OUTCOME_MET: Final = "MET"
OUTCOME_NOT_MET: Final = "NOT_MET"
OUTCOME_INSUFFICIENT_FOR_POLICY: Final = "INSUFFICIENT_FOR_POLICY"

TIMING_PROSPECTIVE: Final = "prospective"
TIMING_RETROSPECTIVE: Final = "retrospective"


class BinomialInputError(ValueError):
    """A caller passed a malformed (wrong type, k > n, ...) argument: a programming error."""


class NumericDomainRefused(Exception):
    """Input outside the supported numeric domain or resource bound (``NUMERIC_DOMAIN_REFUSED``)."""

    code = REASON_NUMERIC_DOMAIN


# --- input normalisation -------------------------------------------------------


def _as_rational(value: object, name: str) -> Fraction:
    """Accept a ``Fraction``, an ``int`` or an ``'a/b'`` string. Floats are refused."""
    if isinstance(value, bool) or isinstance(value, float):
        raise BinomialInputError(f"{name} must be an exact rational, not {type(value).__name__}")
    if isinstance(value, Fraction):
        out = value
    elif isinstance(value, int):
        out = Fraction(value)
    elif isinstance(value, str):
        try:
            out = Fraction(value)
        except (ValueError, ZeroDivisionError) as exc:
            raise BinomialInputError(f"{name} is not a rational string") from exc
    else:
        raise BinomialInputError(f"{name} must be an exact rational")
    if abs(out.numerator) > RATIONAL_COMPONENT_MAX or out.denominator > RATIONAL_COMPONENT_MAX:
        raise NumericDomainRefused(f"{name} exceeds the supported numerator/denominator size")
    return out


def _require_alpha(alpha: object) -> Fraction:
    a = _as_rational(alpha, "alpha")
    # Fraction keeps a positive denominator, so 0 < a < 1 iff 0 < numerator < denominator.
    if not 0 < a.numerator < a.denominator:
        raise NumericDomainRefused("alpha must satisfy 0 < alpha < 1")
    return a


def _require_threshold(t: object) -> Fraction:
    value = _as_rational(t, "threshold")
    if not (0 <= value.numerator <= value.denominator):
        raise NumericDomainRefused("threshold must satisfy 0 <= t <= 1")
    return value


def _require_counts(k: object, n: object) -> tuple[int, int]:
    if (
        isinstance(k, bool)
        or isinstance(n, bool)
        or not isinstance(k, int)
        or not isinstance(n, int)
    ):
        raise BinomialInputError("k and n must be integers")
    if n < 0 or k < 0 or k > n:
        raise BinomialInputError("need 0 <= k <= n")
    if n > N_MAX:
        raise NumericDomainRefused(f"n exceeds N_MAX={N_MAX}")
    return k, n


# --- exact tail ----------------------------------------------------------------


def _tail_parts(n: int, k: int, p: Fraction) -> tuple[int, int]:
    """(numerator, denominator) of S_k(p) WITHOUT reducing (avoids huge-int gcds)."""
    if not (0 <= k <= n):
        raise BinomialInputError("need 0 <= k <= n")
    if not (0 <= p.numerator <= p.denominator):
        raise BinomialInputError("p must be in [0, 1]")
    a, b = p.numerator, p.denominator
    c = b - a
    apow = [1] * (n + 1)
    cpow = [1] * (n + 1)
    for i in range(1, n + 1):
        apow[i] = apow[i - 1] * a
        cpow[i] = cpow[i - 1] * c
    total = 0
    term_comb = math.comb(n, k)
    for i in range(k, n + 1):
        total += term_comb * apow[i] * cpow[n - i]
        if i < n:
            term_comb = term_comb * (n - i) // (i + 1)
    return total, b**n


def tail_probability(n: int, k: int, p: Fraction) -> Fraction:
    """Exact S_k(p) = P(X >= k), X ~ Bin(n, p), in Fraction arithmetic (3.3, 3.7)."""
    num, den = _tail_parts(n, k, p)
    return Fraction(num, den)


def certificate_holds(n: int, k: int, p: Fraction, alpha: Fraction) -> bool:
    """C(n,k,p,alpha): S_k(p) <= alpha (3.7). Meaningful for k >= 1. Exact integer comparison."""
    num, den = _tail_parts(n, k, p)
    return num * alpha.denominator <= alpha.numerator * den


# --- the bound -----------------------------------------------------------------


def _log_tail(n: int, k: int, p: float, lfact: Sequence[float]) -> float:
    """log S_k(p) in floats (log-sum-exp; ``lfact[i] = lgamma(i + 1)``), 0 < p < 1, k >= 1."""
    lp, lq = math.log(p), math.log1p(-p)
    terms = [lfact[n] - lfact[i] - lfact[n - i] + i * lp + (n - i) * lq for i in range(k, n + 1)]
    top = max(terms)
    return top + math.log(sum(math.exp(t - top) for t in terms))


def quantile_estimate(k: int, n: int, alpha: Fraction) -> float:
    """Float Beta^-1(alpha; k, n-k+1), by stdlib bisection. A STARTING ESTIMATE only (3.6).

    Solves S_k(p) = alpha, the same quantile as the Beta inverse CDF, with float
    arithmetic (``math.lgamma``). Never decides a published value: the exact Fraction
    certificate and the bracket search do. Returns 0.0 when k == 0.
    """
    if (
        isinstance(k, bool)
        or isinstance(n, bool)
        or not (isinstance(k, int) and isinstance(n, int))
    ):
        raise ValueError("counts must be integers")
    if n < 1 or k < 0 or k > n:
        raise ValueError("need 0 <= k <= n and n >= 1")
    a = float(alpha)
    if not 0.0 < a < 1.0:
        raise ValueError("alpha outside its domain")
    if k == 0:
        return 0.0
    target = math.log(a)
    lfact = [math.lgamma(i + 1) for i in range(n + 1)]
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2.0
        if not 0.0 < mid < 1.0:
            break
        if _log_tail(n, k, mid, lfact) <= target:  # S_k is increasing in p
            lo = mid
        else:
            hi = mid
    return lo


@dataclass(frozen=True)
class CertificateRecord:
    """One exact certificate evaluation at a grid point, recorded for offline re-verification."""

    grid_numerator: int
    p: str  # 'j/10**6' as an exact rational string
    tail_floor_1e40: int  # floor(S_k(p) * 10**40): informational; the verifier recomputes exactly
    holds: bool


@dataclass(frozen=True)
class LowerBound:
    """Computed bound for n > 0. ``certificate_at_published`` / ``_at_next`` are None for k = 0."""

    method_id: str
    n: int
    k: int
    alpha: str  # exact rational string 'a/b'
    lower_bound: str  # six-decimal Decimal string, e.g. '0.900000'
    grid_numerator: int  # published value is grid_numerator / 10**6
    certificate_at_published: CertificateRecord | None
    certificate_at_next: CertificateRecord | None  # None when k = 0 or published == 1


def _record(n: int, k: int, j: int, alpha: Fraction) -> CertificateRecord:
    p = Fraction(j, GRID_DENOMINATOR)
    num, den = _tail_parts(n, k, p)
    floor_1e40 = (num * 10**40) // den  # small int: no huge-int-to-str
    holds = num * alpha.denominator <= alpha.numerator * den
    return CertificateRecord(j, f"{p.numerator}/{p.denominator}", floor_1e40, holds)


def format_grid(j: int) -> str:
    return f"{j // GRID_DENOMINATOR}.{j % GRID_DENOMINATOR:06d}"


def _bracket_upward(holds: Callable[[int], bool], start: int, top: int) -> tuple[int, int]:
    """Gallop up from a certified ``start``: return (lo, hi) with holds(lo) and not holds(hi)."""
    lo, step = start, 1
    while True:
        cand = lo + step
        if cand > top:
            return lo, top + 1
        if not holds(cand):
            return lo, cand
        lo, step = cand, step * 2


def _bracket_downward(holds: Callable[[int], bool], start: int) -> tuple[int, int]:
    """Gallop down from an uncertified ``start``: return (lo, hi); lo = 0 is always certified."""
    hi, step = start, 1
    while True:
        cand = hi - step
        if cand <= 0:
            return 0, hi
        if holds(cand):
            return cand, hi
        hi, step = cand, step * 2


def _largest_certified_grid_point(n: int, k: int, alpha: Fraction) -> int:
    """Largest j in [0, 10**6] with C(n,k,j/10**6,alpha); C(0) always holds, C is monotone."""
    top = GRID_DENOMINATOR
    cache: dict[int, bool] = {}

    def holds(j: int) -> bool:
        if j not in cache:
            cache[j] = certificate_holds(n, k, Fraction(j, GRID_DENOMINATOR), alpha)
        return cache[j]

    j0 = int(math.floor(quantile_estimate(k, n, alpha) * GRID_DENOMINATOR))
    j0 = min(max(j0, 0), top)
    lo, hi = _bracket_upward(holds, j0, top) if holds(j0) else _bracket_downward(holds, j0)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if holds(mid):
            lo = mid
        else:
            hi = mid
    return lo


def compute_lower_bound(k: int, n: int, alpha: object) -> LowerBound | None:
    """Canonical published bound (3.3, 3.6, 3.7). Returns ``None`` for n = 0 (no bound).

    Raises ``NumericDomainRefused`` for out-of-domain alpha / n and
    ``BinomialInputError`` for malformed counts.
    """
    a = _require_alpha(alpha)
    k, n = _require_counts(k, n)
    alpha_str = f"{a.numerator}/{a.denominator}"
    if n == 0:
        return None
    if k == 0:
        return LowerBound(METHOD_ID, n, k, alpha_str, format_grid(0), 0, None, None)
    j = _largest_certified_grid_point(n, k, a)
    at_pub = _record(n, k, j, a)
    at_next = _record(n, k, j + 1, a) if j < GRID_DENOMINATOR else None
    if not at_pub.holds or (at_next is not None and at_next.holds):  # pragma: no cover - defensive
        raise ArithmeticError("canonical publication invariant violated")
    return LowerBound(METHOD_ID, n, k, alpha_str, format_grid(j), j, at_pub, at_next)


# --- n_min and the exact test --------------------------------------------------


def n_min(t: object, alpha: object) -> int:
    """Least n >= 1 with t**n <= alpha, verified exactly: t**n <= alpha < t**(n-1) (5.5).

    ``t`` in [0, 1). t = 0 gives 1. Raises ``NumericDomainRefused`` if the answer
    exceeds ``N_MAX`` (no n inside the supported domain could reach it).
    """
    a = _require_alpha(alpha)
    tv = _require_threshold(t)
    if tv.numerator >= tv.denominator:
        raise BinomialInputError("n_min is undefined for t = 1")
    if tv.numerator == 0:
        return 1
    if tv**N_MAX > a:  # exact feasibility: no n <= N_MAX can reach alpha
        raise NumericDomainRefused("n_min exceeds the supported n range")
    m = min(N_MAX, max(1, math.ceil(math.log(float(a)) / math.log(float(tv)))))
    while tv**m > a:  # exact correction; terminates at or before N_MAX by feasibility
        m += 1
    while m > 1 and tv ** (m - 1) <= a:
        m -= 1
    if m > N_MAX:  # pragma: no cover - unreachable given the feasibility check
        raise NumericDomainRefused("n_min exceeds the supported n range")
    return m


def exact_clearance(k: int, n: int, t: object, alpha: object) -> bool:
    """Exact predicate "the lower-bound criterion clears t" (5.2); false for k = 0, t > 0."""
    a = _require_alpha(alpha)
    tv = _require_threshold(t)
    k, n = _require_counts(k, n)
    if n == 0:
        return False
    if tv.numerator == 0:
        return True
    if k == 0:
        return False
    return certificate_holds(n, k, tv, a)


# --- eligibility (section 4) ---------------------------------------------------


@dataclass(frozen=True)
class Eligibility:
    eligible: bool
    reason_code: str
    checks_not_performed: tuple[str, ...] = ()


def assess_eligibility(
    *,
    item_independence: str,
    cluster_key_has_multi_item_cluster: bool = False,
    duplicate_items_detected: bool | None = None,
    selection_overlap_detected: bool | None = None,
    abstention_treatment: str = ABSTENTION_COUNT_AS_FAILURE,
    incomplete_execution: bool = False,
    denominator_mismatch: bool = False,
    holdout_reuse_unsupported: bool = False,
    numeric_domain_refused: bool = False,
) -> Eligibility:
    """Closed-code eligibility (4.1-4.4). First failing check in the order below wins.

    ``None`` for a mandatory data check means "not performed": recorded, never treated as passed
    or as a hit (4.3).
    """
    not_performed = tuple(
        name
        for name, value in (
            ("duplicate_items", duplicate_items_detected),
            ("selection_overlap", selection_overlap_detected),
        )
        if value is None
    )

    def result(code: str) -> Eligibility:
        return Eligibility(code == REASON_ELIGIBLE, code, not_performed)

    if item_independence == INDEPENDENCE_CLUSTERED or cluster_key_has_multi_item_cluster:
        return result(REASON_CLUSTERED_DECLARED)
    if item_independence != INDEPENDENCE_IID:
        return result(REASON_NOT_IID_ATTESTED)
    if duplicate_items_detected:
        return result(REASON_DUPLICATE_ITEMS)
    if selection_overlap_detected:
        return result(REASON_SELECTION_OVERLAP)
    if abstention_treatment != ABSTENTION_COUNT_AS_FAILURE:
        return result(REASON_ABSTENTION_EXCLUDED)
    if incomplete_execution:
        return result(REASON_INCOMPLETE_EXECUTION)
    if denominator_mismatch:
        return result(REASON_DENOMINATOR_MISMATCH)
    if holdout_reuse_unsupported:
        return result(REASON_HOLDOUT_REUSE)
    if numeric_domain_refused:
        return result(REASON_NUMERIC_DOMAIN)
    return result(REASON_ELIGIBLE)


# --- denominator reconciliation (3.2) ------------------------------------------


@dataclass(frozen=True)
class Reconciliation:
    """n is the frozen sample size. ``reason_code`` is ELIGIBLE or a refusal code."""

    reason_code: str
    n: int | None
    k: int | None
    missing_ids: tuple[str, ...] = ()
    duplicate_ids: tuple[str, ...] = ()
    extra_ids: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.reason_code == REASON_ELIGIBLE


def reconcile_denominator(
    frozen_member_ids: Iterable[str],
    results: Iterable[tuple[str, bool | None]] | Mapping[str, bool | None],
    *,
    missing_row_policy: str = MISSING_COUNT_AS_FAILURE,
) -> Reconciliation:
    """Reconcile result rows against the frozen membership (3.2, N3).

    Each result is ``(id, outcome)``; ``True`` is a pass, ``False`` / ``None`` (error, timeout,
    abstention, null metric) is a failure and stays in n. Order of checks:

    1. duplicate result ids, duplicate frozen ids, or result ids that are not frozen members
       -> ``DENOMINATOR_MISMATCH`` (under either missing-row policy);
    2. absent frozen members: ``count_missing_as_failure`` normalises them to failures BEFORE
       the reconciliation (so they are never a mismatch); ``refuse_incomplete`` gives
       ``INCOMPLETE_EXECUTION``.
    """
    if missing_row_policy not in (MISSING_COUNT_AS_FAILURE, MISSING_REFUSE_INCOMPLETE):
        raise BinomialInputError("unknown missing_row_policy")
    frozen_list = list(frozen_member_ids)
    frozen = set(frozen_list)
    rows: Sequence[tuple[str, bool | None]] = (
        list(results.items()) if isinstance(results, Mapping) else list(results)
    )
    for _id, outcome in rows:
        if outcome is not None and not isinstance(outcome, bool):
            raise BinomialInputError("outcome must be True, False or None")

    seen: set[str] = set()
    dup: set[str] = set()
    for rid, _ in rows:
        (dup if rid in seen else seen).add(rid)
    frozen_dup = (
        {i for i, c in Counter(frozen_list).items() if c > 1}
        if len(frozen) != len(frozen_list)
        else set()
    )
    extras = tuple(sorted(seen - frozen))
    if dup or extras or frozen_dup:
        return Reconciliation(
            REASON_DENOMINATOR_MISMATCH,
            None,
            None,
            duplicate_ids=tuple(sorted(dup | frozen_dup)),
            extra_ids=extras,
        )
    missing = tuple(sorted(frozen - seen))
    if missing and missing_row_policy == MISSING_REFUSE_INCOMPLETE:
        return Reconciliation(REASON_INCOMPLETE_EXECUTION, None, None, missing_ids=missing)
    k = sum(1 for _, outcome in rows if outcome is True)
    return Reconciliation(REASON_ELIGIBLE, len(frozen), k, missing_ids=missing)


# --- verdicts (section 5) ------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """Evidence status and policy outcome are separate fields (5.3).

    ``bound`` is present only when status is BOUND_COMPUTED. ``refusal_code`` is set only
    for NOT_ELIGIBLE. ``threshold_timing`` carries the retrospective label as a field only
    (6.2/N1); no policy record is created here.
    """

    evidence_status: str
    policy_outcome: str | None
    refusal_code: str | None
    bound: LowerBound | None
    n: int | None
    k: int | None
    alpha: str | None
    threshold: str | None
    threshold_timing: str | None
    n_min: int | None
    exact_clearance: bool | None
    vacuous: bool
    decided_by_exact_test: bool
    published_below_threshold: bool


def _not_eligible(code: str, **kw: object) -> Verdict:
    base: dict[str, object] = {
        "evidence_status": STATUS_NOT_ELIGIBLE,
        "policy_outcome": None,
        "refusal_code": code,
        "bound": None,
        "n": None,
        "k": None,
        "alpha": None,
        "threshold": None,
        "threshold_timing": None,
        "n_min": None,
        "exact_clearance": None,
        "vacuous": False,
        "decided_by_exact_test": False,
        "published_below_threshold": False,
    }
    base.update(kw)
    return Verdict(**base)  # type: ignore[arg-type]


def _rstr(x: Fraction) -> str:
    return f"{x.numerator}/{x.denominator}"


def _policy_outcome(
    k: int,
    n: int,
    alpha: Fraction,
    tv: Fraction | None,
    nm: int | None,
    bound: LowerBound,
) -> tuple[str | None, bool | None, bool, bool]:
    """Threshold decision: (outcome, exact clearance, vacuous, published_below_threshold)."""
    if tv is None:
        return None, None, False, False
    clears = exact_clearance(k, n, tv, alpha)
    vacuous = False
    if tv.numerator == 0:
        outcome, vacuous = OUTCOME_MET, True
    elif n < (nm or 1):
        outcome = OUTCOME_INSUFFICIENT_FOR_POLICY
    else:
        outcome = OUTCOME_MET if clears else OUTCOME_NOT_MET
    below = outcome == OUTCOME_MET and Fraction(bound.grid_numerator, GRID_DENOMINATOR) < tv
    return outcome, clears, vacuous, below


def evaluate(
    k: int,
    n: int,
    alpha: object,
    threshold: object | None = None,
    *,
    eligibility: Eligibility | None = None,
    threshold_timing: str = TIMING_PROSPECTIVE,
) -> Verdict:
    """Total-precedence verdict (5.3, 5.4, 5.6).

    1. Invalid / ineligible input (eligibility, out-of-domain, t = 1) -> NOT_ELIGIBLE, no bound.
    2. Eligible and n = 0 -> INSUFFICIENT_EVIDENCE.
    3. Eligible, n > 0 -> BOUND_COMPUTED, then the threshold decision if a threshold is given.
    """
    if threshold_timing not in (TIMING_PROSPECTIVE, TIMING_RETROSPECTIVE):
        raise BinomialInputError("unknown threshold_timing")
    if eligibility is not None and not eligibility.eligible:
        return _not_eligible(eligibility.reason_code)
    try:
        a = _require_alpha(alpha)
        tv = None if threshold is None else _require_threshold(threshold)
        kk, nn = _require_counts(k, n)
    except NumericDomainRefused:
        return _not_eligible(REASON_NUMERIC_DOMAIN)
    if tv is not None and tv.numerator == tv.denominator:
        return _not_eligible(REASON_POLICY_UNREACHABLE)

    common: dict[str, object] = {
        "n": nn,
        "k": kk,
        "alpha": _rstr(a),
        "threshold": None if tv is None else _rstr(tv),
        "threshold_timing": None if tv is None else threshold_timing,
    }
    if nn == 0:
        return Verdict(
            evidence_status=STATUS_INSUFFICIENT_EVIDENCE,
            policy_outcome=None,
            refusal_code=None,
            bound=None,
            n_min=None,
            exact_clearance=None,
            vacuous=False,
            decided_by_exact_test=False,
            published_below_threshold=False,
            **common,  # type: ignore[arg-type]
        )
    try:
        bound = compute_lower_bound(kk, nn, a)
        nm = None if tv is None else n_min(tv, a)
    except NumericDomainRefused:
        return _not_eligible(REASON_NUMERIC_DOMAIN)
    if bound is None:
        raise RuntimeError("compute_lower_bound returned no bound for n > 0")

    outcome, clears, vacuous, below = _policy_outcome(kk, nn, a, tv, nm, bound)
    return Verdict(
        evidence_status=STATUS_BOUND_COMPUTED,
        policy_outcome=outcome,
        refusal_code=None,
        bound=bound,
        n_min=nm,
        exact_clearance=clears,
        vacuous=vacuous,
        decided_by_exact_test=below,
        published_below_threshold=below,
        **common,  # type: ignore[arg-type]
    )


# --- power helper (5.7; not a gate) --------------------------------------------


def critical_k(n: int, t: object, alpha: object) -> int:
    """Least k >= 1 with S_k(t) <= alpha, or n + 1 if none (the Appendix A ``cut``).

    At t = 0 every outcome is MET when n > 0 (5.2), so the critical count is 0;
    n = 0 admits no inference (n + 1 = 1).
    """
    a = _require_alpha(alpha)
    tv = _require_threshold(t)
    _, n = _require_counts(0, n)
    if tv.numerator == 0:
        return 0 if n > 0 else 1
    answer = n + 1
    for kk in range(n, 0, -1):
        if certificate_holds(n, kk, tv, a):
            answer = kk
        else:
            break
    return answer


def power_at(n: int, t: object, alpha: object, p_star: object) -> Fraction:
    """Exact P(MET | p*) at sample size n: S_{k*}(p*) with k* = critical_k (0 if none)."""
    ps = _as_rational(p_star, "p_star")
    if not (0 <= ps.numerator <= ps.denominator):
        raise NumericDomainRefused("p_star must be in [0, 1]")
    kc = critical_k(n, t, alpha)
    if kc > n:
        return Fraction(0)
    return tail_probability(n, kc, ps)


def smallest_n_attaining_power(
    t: object,
    alpha: object,
    p_star: object,
    target: object = Fraction(4, 5),
    *,
    n_cap: int = 500,
) -> int | None:
    """Smallest n with power >= target. NOT monotone: larger n need not attain the target (5.7).

    Returns None if no n <= n_cap attains it.
    """
    goal = _as_rational(target, "target")
    if not (0 <= goal.numerator <= goal.denominator):
        raise NumericDomainRefused("target must be in [0, 1]")
    for n in range(1, min(n_cap, N_MAX) + 1):
        if power_at(n, t, alpha, p_star) >= goal:
            return n
    return None
