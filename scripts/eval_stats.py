"""Small-sample statistics for the evaluation scripts (Python standard library only).

exact_paired_sign_flip() is the two-sided paired sign-flip test of
evaluate_recall.paired_randomization without Monte Carlo noise: it enumerates
every sign pattern of the k non-zero paired differences (k <= 20) with the same
statistic and tie rule.

rate_upper_bounds() gives one-sided upper confidence bounds for a binomial
proportion: the Wilson score bound and the exact Clopper-Pearson bound
(bisection on the binomial CDF whose log coefficients come from math.lgamma;
zero events use the closed form 1 - alpha^(1/n)).

hypergeometric_upper_bound() gives the exact one-sided upper bound on the
number of misses K in a finite population of N items from x misses in a
uniform random sample of k items drawn without replacement: the largest K with
P(X <= x | N, K, k) >= alpha (Callaghan and Mueller-Hansen, Systematic Reviews
9:273, 2020, inverted from a test into a bound). It compares exact integers
against alpha taken from the decimal text of the confidence, so no float CDF
is involved. scripts/real_vault_audit.py uses it; evaluate_recall.py and
flaky_repeat.py do not.

item_variance_components() splits the variance of a mean pass rate over items
that were each run R times into a between-item part and a within-item part
(method of moments; motivated by arXiv:2606.00920) and adds an item-clustered bootstrap
interval. Fewer than two items, unequal run counts or fewer than two runs per
item give a reason instead of estimates; outcomes other than 0, 1 or bool and
invalid settings raise ValueError. The variance of the mean and the interval
take the runs of different items as independent.
scripts/evaluate_tool_matrix.py uses it when repeats is 2 or more.

fix_transition_report() scores a corrected memory against the uncorrected one
and a fresh start on the same targets (arXiv:2609.34603): the two gains, the
eight transition counts and, with a correction date, the same numbers for
targets seen before and after it. retention_gate() chooses keep or drop for
stale memory per regime from paired calibration outcomes and keeps unless drop
is better (arXiv:2611.17338). scripts/evaluate_memory_updates.py uses both.

All of them describe uncertainty for human judgement. Callers report them next
to the existing metrics and never turn them into gates. retention_gate() is the
one exception in name only: it picks a retention policy from calibration data
and is no pass or fail check for a release.
"""
from __future__ import annotations

import bisect
from datetime import date
from fractions import Fraction
import hashlib
import math
import random
from statistics import NormalDist
from typing import Callable, Sequence

EXACT_PAIRED_MAX_NONZERO = 20
# Same tie rule as paired_randomization: a pattern counts when |sum| >= |observed| - 1e-12.
TIE_TOLERANCE = 1e-12
EXACT_PAIRED_METHOD = ('paired sign-flip; two-sided; exact enumeration of all 2^k sign patterns '
                       'of the k non-zero differences')
HYPERGEOMETRIC_METHOD = 'hypergeometric_exact_inversion; integer bisection over K'
PAIRED_BOOTSTRAP_METHOD = 'paired percentile bootstrap; deterministic seed; flat and optional stratified macro'
CROSS_FIT_METHOD = 'deterministic two-fold SHA-256 hash cross-fitting; out-of-fold evaluation'
HOLM_BONFERRONI_SCHEMA = 'agentic-vault/holm-bonferroni/v1'
HOLM_BONFERRONI_METHOD = 'Holm (1979) step-down sequentially rejective FWER adjustment'
PPI_PP_SCHEMA = 'agentic-vault/ppi-pp-mean/v1'
PPI_PP_METHOD = 'PPI++ power-tuned prediction-powered mean estimator and asymptotic normal CI (Angelopoulos, Duchi & Zrnic)'
JEFFREYS_E_VALUE_SCHEMA = 'agentic-vault/jeffreys-e-value/v1'
JEFFREYS_E_VALUE_METHOD = (
    'Jeffreys Beta(1/2, 1/2) mixture e-value and Ville anytime-valid confidence sequence '
    '(Grunwald et al. 2024; Ramdas et al. 2023; Howard et al. 2021)'
)
SEQUENTIAL_E_PROCESS_SCHEMA = 'agentic-vault/sequential-e-process/v1'
ITEM_VARIANCE_SCHEMA = 'agentic-vault/item-variance/v1'
ITEM_VARIANCE_METHOD = ('method of moments for a mean of binary outcomes over items run R times: unbiased '
                        'within-item term, between-item term truncated at zero; item-clustered percentile '
                        'bootstrap with a deterministic seed')
TOST_EQUIVALENCE_SCHEMA = 'agentic-vault/tost-equivalence/v1'
TOST_EQUIVALENCE_METHOD = (
    'Schuirmann (1987) TOST equivalence via (1 - 2*alpha) task-paired percentile bootstrap CI '
    'with equivalence-gated HarnessTax cost ratio (Pan et al., arXiv:2612.05657v1)'
)
PARETO_STABILITY_SCHEMA = 'agentic-vault/pareto-stability/v1'
PARETO_STABILITY_METHOD = (
    'task-paired bootstrap Pareto frontier membership rate over cost and success '
    '(Pan et al., arXiv:2612.05657v1 Appendix B.1.10)'
)
FIX_TRANSITIONS_SCHEMA = 'agentic-vault/fix-transitions/v1'
FIX_TRANSITIONS_METHOD = ('paired acceptance of one target set under no memory, the uncorrected memory and the '
                          'corrected memory; correction gain, baseline-relative gain and the eight transition '
                          'counts (arXiv:2609.34603 Eq. 3 and section 5.2)')
RETENTION_GATE_SCHEMA = 'agentic-vault/retention-gate/v1'
RETENTION_GATE_METHOD = ('per-regime calibration gate: drop only where its labelled calibration accuracy is '
                         'above keep, otherwise keep (arXiv:2611.17338 section 6)')
MAX_FIX_TARGETS = 10000
MAX_RETENTION_REGIMES = 64
HOLM_MAX_HYPOTHESES = 10000
E_PROCESS_MAX_OBSERVATIONS = 100000
MAX_PARETO_ARMS = 64
MAX_PARETO_TASKS = 10000


def _as_finite_float(val, msg: str) -> float:
    if type(val) not in (int, float):
        raise ValueError(msg)
    try:
        num = float(val)
    except OverflowError as exc:
        raise ValueError(msg) from exc
    if not math.isfinite(num):
        raise ValueError(msg)
    return num


def paired_differences(baseline, improved) -> list:
    """Return improved - baseline per pair; inputs are validated like paired_randomization."""
    if (not isinstance(baseline, (list, tuple)) or not isinstance(improved, (list, tuple))
            or len(baseline) != len(improved)):
        raise ValueError('paired values must have identical lengths')
    for value in (*baseline, *improved):
        _as_finite_float(value, 'paired values must be finite numbers')
    diffs = [b - a for a, b in zip(baseline, improved)]
    for d in diffs:
        _as_finite_float(d, 'paired differences must be finite numbers')
    return diffs


def minimum_attainable_p_value(nonzero_pairs: int) -> float:
    """Smallest exact two-sided sign-flip p for k non-zero pairs: 2^(1-k), or 1.0 when k = 0."""
    if type(nonzero_pairs) is not int or nonzero_pairs < 0:
        raise ValueError('nonzero_pairs must be a non-negative integer')
    return 2.0 ** (1 - nonzero_pairs) if nonzero_pairs else 1.0


def _signed_sums(values) -> list:
    """Left-to-right sums of every sign pattern of values; index 0 is the all-plus pattern."""
    sums = [0.0]
    for value in values:
        sums = [total + value for total in sums] + [total - value for total in sums]
    return sums


def exact_paired_sign_flip(baseline, improved) -> dict:
    """Exact two-sided paired sign-flip p over the 2^k patterns of the k non-zero differences.

    A zero difference never changes a sum, so these 2^k patterns give the same
    null distribution as all 2^n patterns. The observed pattern and its full
    reversal always count, so p >= 2^(1-k). With no pairs p is None, as in the
    Monte Carlo test. More than EXACT_PAIRED_MAX_NONZERO non-zero pairs raise
    ValueError; callers fall back to the Monte Carlo test.
    """
    delta = paired_differences(baseline, improved)
    nonzero = [value for value in delta if value != 0]
    k = len(nonzero)
    if k > EXACT_PAIRED_MAX_NONZERO:
        raise ValueError(f'exact enumeration supports at most {EXACT_PAIRED_MAX_NONZERO} non-zero pairs')
    n = len(delta)
    p_value = None
    if n:
        # Meet in the middle: each pattern sum is fl(left + right) of two half sums.
        # The observed statistic uses the same association, so it equals abs(sum(delta))
        # up to float rounding and the observed pattern always counts.
        left, right = _signed_sums(nonzero[:k // 2]), _signed_sums(nonzero[k // 2:])
        threshold = abs(left[0] + right[0]) - TIE_TOLERANCE
        if threshold <= 0:
            p_value = 1.0
        else:
            right.sort()
            extreme = 0
            for half in left:
                def key(value, half=half):
                    return half + value
                # fl(half + value) never decreases as value grows, so each tail of the
                # sorted half sums is contiguous and bisect counts it without approximation.
                extreme += len(right) - bisect.bisect_left(right, threshold, key=key)
                extreme += bisect.bisect_right(right, -threshold, key=key)
            p_value = extreme / 2 ** k
    total = sum(delta)
    return {'method': EXACT_PAIRED_METHOD, 'paired_query_count': n, 'nonzero_pair_count': k,
            'mean_delta': total / n if n else None, 'p_value': p_value,
            'minimum_attainable_p_value': minimum_attainable_p_value(k)}


def _check_counts(events, trials) -> None:
    if type(events) is not int or type(trials) is not int:
        raise ValueError('events and trials must be integers')
    if trials < 1 or not 0 <= events <= trials:
        raise ValueError('rate bounds need at least one trial and 0 <= events <= trials')


def confidence_alpha(confidence) -> float:
    """Validate a one-sided confidence level and return alpha = 1 - confidence."""
    if type(confidence) is not float or not 0.5 < confidence < 1:
        raise ValueError('confidence must be a float strictly between 0.5 and 1')
    return 1.0 - confidence


def wilson_upper_bound(events: int, trials: int, *, confidence: float = 0.95) -> float:
    """One-sided Wilson score upper bound: the upper root with z at the one-sided quantile."""
    _check_counts(events, trials)
    confidence_alpha(confidence)
    z = NormalDist().inv_cdf(confidence)
    rate, z2 = events / trials, z * z
    centre = rate + z2 / (2 * trials)
    spread = z * math.sqrt(rate * (1 - rate) / trials + z2 / (4 * trials * trials))
    return min(1.0, (centre + spread) / (1 + z2 / trials))


def _binomial_cdf(log_coefficients: list, trials: int, probability: float) -> float:
    """P(X <= len(log_coefficients) - 1) for X ~ Binomial(trials, probability), 0 < probability < 1."""
    log_p, log_q = math.log(probability), math.log1p(-probability)
    return math.fsum(math.exp(log_c + i * log_p + (trials - i) * log_q)
                     for i, log_c in enumerate(log_coefficients))


def _log_binomial_coefficients(trials: int, events: int) -> list:
    """log C(trials, i) for i = 0..events from math.lgamma, without big integers.

    math.comb grows to thousands of digits for large trials (n = 20,000), which
    made the coefficients the slow part of the bound; lgamma keeps every term a
    float. Both ends are exactly 0.0 because lgamma(1) is 0.
    """
    log_factorial = math.lgamma(trials + 1)
    return [log_factorial - math.lgamma(i + 1) - math.lgamma(trials - i + 1) for i in range(events + 1)]


def _clopper_pearson_bisection(events: int, trials: int, alpha: float) -> float:
    """Solve P(X <= events | trials, p) = alpha for p; the CDF falls as p grows.

    Returns the bracket end whose computed CDF is at most alpha, so the bound is
    never below the root of the computed CDF by more than float spacing.
    """
    log_coefficients = _log_binomial_coefficients(trials, events)
    low, high = 0.0, 1.0
    for _ in range(2048):
        middle = (low + high) / 2
        if middle in (low, high):
            break
        if _binomial_cdf(log_coefficients, trials, middle) > alpha:
            low = middle
        else:
            high = middle
    return high


def clopper_pearson_upper_bound(events: int, trials: int, *, confidence: float = 0.95) -> float:
    """One-sided exact (Clopper-Pearson) upper bound for a binomial proportion.

    Zero events use the closed form 1 - alpha^(1/n); all events give 1.
    """
    _check_counts(events, trials)
    alpha = confidence_alpha(confidence)
    if events == trials:
        return 1.0
    if events == 0:
        return -math.expm1(math.log(alpha) / trials)
    return _clopper_pearson_bisection(events, trials, alpha)


def rate_upper_bounds(events: int, trials: int, *, confidence: float = 0.95) -> dict:
    """Both one-sided upper bounds with the numerator and denominator they describe."""
    clopper_pearson = clopper_pearson_upper_bound(events, trials, confidence=confidence)
    return {'numerator': events, 'denominator': trials, 'observed_rate': events / trials,
            'confidence': confidence,
            'wilson_upper': wilson_upper_bound(events, trials, confidence=confidence),
            'clopper_pearson_upper': clopper_pearson,
            'clopper_pearson_method': ('all_events' if events == trials else
                                       'zero_event_closed_form' if not events else 'binomial_cdf_bisection')}


def exact_alpha(confidence) -> Fraction:
    """Validate a confidence like confidence_alpha and return 1 - confidence as an exact fraction.

    The fraction comes from the decimal text of the float (0.95 -> 1/20).
    1 - Fraction(0.95) would carry the binary error of the float instead
    (0.050000000000000044 as a float).
    """
    confidence_alpha(confidence)
    return 1 - Fraction(repr(confidence))


def _check_population_counts(misses, sample, population) -> None:
    if type(misses) is not int or type(sample) is not int or type(population) is not int:
        raise ValueError('misses, sample and population must be integers')
    if population < 1 or not 0 <= misses <= sample <= population:
        raise ValueError('hypergeometric bounds need population >= 1 and 0 <= misses <= sample <= population')


def _hypergeometric_cdf_numerator(misses: int, sample: int, population: int, total: int) -> int:
    """C(N, k) * P(X <= misses) for X ~ Hypergeometric(N, total, k), as an exact integer.

    The sum of C(K, i) * C(N - K, k - i) over the feasible i <= misses. Each
    term after the first comes from the one before it; the division is exact
    because both terms are integers. Every term is at most C(N, k) <= N**k, so
    the integers have at most about k*log2(N) bits: linear in k and only
    logarithmic in N.
    """
    first = max(0, sample - (population - total))
    last = min(misses, total)
    if first > last:
        return 0
    term = math.comb(total, first) * math.comb(population - total, sample - first)
    numerator = term
    for i in range(first, last):
        term = term * (total - i) * (sample - i) // ((i + 1) * (population - total - sample + i + 1))
        numerator += term
    return numerator


def hypergeometric_upper_bound(misses: int, sample: int, population: int, *,
                               confidence: float = 0.95) -> dict:
    """Exact one-sided upper bound on the misses K among N items from x misses in k sampled.

    Returns the largest K in [x, N] with P(X <= x | N, K, k) >= alpha, where
    X ~ Hypergeometric(N, K, k) and alpha = exact_alpha(confidence). The CDF
    never increases as K grows, so a bisection finds it; K = x always passes,
    and every K above N - (k - x) fails because the CDF is 0 there. The bound
    is below the true K with probability at most alpha when the k items are a
    uniform random draw without replacement. x = k gives N, k = N gives x, and
    k = 0 gives N (no information). upper_miss_share is upper_misses / N.
    """
    _check_population_counts(misses, sample, population)
    alpha = exact_alpha(confidence)
    # P(X <= x) >= p/q, compared as C(N, k) * P(X <= x) * q >= p * C(N, k).
    threshold = alpha.numerator * math.comb(population, sample)
    low, high = misses, population - (sample - misses) + 1
    while high - low > 1:
        middle = (low + high) // 2
        if _hypergeometric_cdf_numerator(misses, sample, population, middle) * alpha.denominator >= threshold:
            low = middle
        else:
            high = middle
    return {'misses': misses, 'sample': sample, 'population': population, 'confidence': confidence,
            'upper_misses': low, 'upper_miss_share': low / population, 'method': HYPERGEOMETRIC_METHOD}


def _percentile_ci(samples: list[float], confidence: float) -> tuple[float, float]:
    ordered = sorted(samples)
    count = len(ordered)
    alpha_half = exact_alpha(confidence) / 2
    low_idx = max(0, min(count - 1, math.floor(alpha_half * (count - 1))))
    high_idx = max(0, min(count - 1, math.ceil((1 - alpha_half) * (count - 1))))
    return ordered[low_idx], ordered[high_idx]


def paired_bootstrap_ci(
    baseline,
    improved,
    *,
    strata=None,
    confidence: float = 0.95,
    resamples: int = 2000,
    seed: int = 1707,
) -> dict:
    """Two-sided paired percentile bootstrap CI for mean(improved - baseline).

    When ``strata`` (a sequence of non-empty stratum labels aligned with the pairs)
    is given, also reports ``stratified_macro`` by resampling independently within
    each stratum and macro-averaging stratum means with equal stratum weight.
    Descriptive only; callers must never turn bootstrap intervals into gates.
    """
    delta = paired_differences(baseline, improved)
    confidence_alpha(confidence)
    if type(resamples) is not int or not 100 <= resamples <= 20000:
        raise ValueError('resamples must be an integer between 100 and 20000')
    if type(seed) is not int:
        raise ValueError('seed must be an integer')
    n = len(delta)
    if strata is not None:
        if not isinstance(strata, (list, tuple)) or len(strata) != n:
            raise ValueError('strata must have the same length as paired values')
        if any(type(label) is not str or not label.strip() for label in strata):
            raise ValueError('strata labels must be non-empty strings')
    if not n:
        result = {
            'method': PAIRED_BOOTSTRAP_METHOD,
            'confidence': confidence,
            'resamples': resamples,
            'seed': seed,
            'paired_query_count': 0,
            'mean_delta': None,
            'ci_low': None,
            'ci_high': None,
        }
        if strata is not None:
            result['stratified_macro'] = None
        return result

    observed = math.fsum(delta) / n
    rng = random.Random(seed)
    flat_means = [
        math.fsum(delta[rng.randrange(n)] for _ in range(n)) / n
        for _ in range(resamples)
    ]
    ci_low, ci_high = _percentile_ci(flat_means, confidence)
    result = {
        'method': PAIRED_BOOTSTRAP_METHOD,
        'confidence': confidence,
        'resamples': resamples,
        'seed': seed,
        'paired_query_count': n,
        'mean_delta': observed,
        'ci_low': ci_low,
        'ci_high': ci_high,
    }
    if strata is not None:
        groups: dict[str, list[float]] = {}
        for label, value in zip(strata, delta):
            groups.setdefault(label, []).append(value)
        ordered_keys = sorted(groups)
        group_values = [groups[key] for key in ordered_keys]
        group_count = len(group_values)
        obs_macro = math.fsum(math.fsum(vals) / len(vals) for vals in group_values) / group_count
        srng = random.Random(seed ^ 0x5F3759DF)
        macro_means = []
        for _ in range(resamples):
            stratum_means = [
                math.fsum(vals[srng.randrange(len(vals))] for _ in range(len(vals))) / len(vals)
                for vals in group_values
            ]
            macro_means.append(math.fsum(stratum_means) / group_count)
        s_low, s_high = _percentile_ci(macro_means, confidence)
        result['stratified_macro'] = {
            'stratum_count': group_count,
            'strata': {key: len(groups[key]) for key in ordered_keys},
            'observed_macro_delta': obs_macro,
            'ci_low': s_low,
            'ci_high': s_high,
        }
    return result


def item_variance_components(
    items,
    *,
    confidence: float = 0.95,
    resamples: int = 2000,
    seed: int = 1707,
) -> dict:
    """Between-item and within-item variance of a mean of binary outcomes over items run R times.

    ``items`` is a list or tuple of items; each item is the list or tuple of its
    outcomes (0, 1 or bool), one per run. With N items, R runs per item and p_i
    the mean of item i (method of moments; motivated by arXiv:2606.00920):

    - ``mean`` is the mean of the p_i, which equals the pooled rate because R is the same for every item.
    - ``within_item_variance`` is the mean over items of p_i * (1 - p_i) * R / (R - 1);
      the factor makes each term unbiased for the variance of one run of that item.
    - ``between_item_variance_raw`` is the sample variance of the p_i (divisor N - 1)
      minus within_item_variance / R. Noise can make it negative; then
      ``between_item_variance`` is 0, ``between_item_variance_truncated`` is true and
      ``icc`` is 0.
    - ``variance_of_mean`` is (between_item_variance + within_item_variance / R) / N.
    - ``icc`` is between_item_variance / (between_item_variance + within_item_variance).
    - ``bootstrap`` draws N items with replacement ``resamples`` times from
      random.Random(seed), keeps the R outcomes of a drawn item together and gives
      the two-sided percentile interval of the resampled means.

    ``computed`` is false and every estimate is None when ``reason`` is
    ``fewer_than_two_items``, ``unequal_repeats`` or ``fewer_than_two_repeats``;
    ``repeats`` is None when the run counts differ or there is no item. When every
    outcome is equal ``computed`` is true, both variances are 0, ``icc`` is None and
    ``reason`` is ``zero_total_variance``. The point estimates are exact fractions
    rounded once to float, so no result is NaN or infinite. ``items`` or an item
    that is not a list or tuple, an outcome other than 0, 1 or bool, and an invalid
    ``confidence``, ``resamples`` or ``seed`` raise ValueError. The bootstrap makes
    ``resamples`` times N draws and N has no upper limit.

    Descriptive only. It assumes that the runs of an item are independent draws with
    one success probability and that the runs of different items are independent.
    When items move together (for example run k uses the same seed in every item),
    ``variance_of_mean`` is too small and the bootstrap interval too narrow: if every
    item has the same outcomes, the interval has zero width and, while the first
    assumption holds, ``variance_of_mean`` is on average the variance of the mean
    divided by N. Estimates from few items or runs are noisy, and nothing here
    corrects the mean or may be used as a gate.
    """
    if not isinstance(items, (list, tuple)):
        raise ValueError('items must be a list or tuple of outcome lists')
    confidence_alpha(confidence)
    if type(resamples) is not int or not 100 <= resamples <= 20000:
        raise ValueError('resamples must be an integer between 100 and 20000')
    if type(seed) is not int:
        raise ValueError('seed must be an integer')
    successes: list[int] = []
    for item in items:
        if not isinstance(item, (list, tuple)):
            raise ValueError('every item must be a list or tuple of outcomes')
        if any(type(value) is not bool and (type(value) is not int or value not in (0, 1)) for value in item):
            raise ValueError('outcomes must contain only 0, 1, or bool values')
        successes.append(sum(1 for value in item if value))
    n = len(items)
    run_counts = {len(item) for item in items}
    repeats = next(iter(run_counts)) if len(run_counts) == 1 else None
    result = {
        'schema': ITEM_VARIANCE_SCHEMA,
        'method': ITEM_VARIANCE_METHOD,
        'computed': False,
        'reason': None,
        'n_items': n,
        'repeats': repeats,
        'mean': None,
        'within_item_variance': None,
        'between_item_variance': None,
        'between_item_variance_raw': None,
        'between_item_variance_truncated': None,
        'variance_of_mean': None,
        'icc': None,
        'bootstrap': {'confidence': confidence, 'resamples': resamples, 'seed': seed,
                      'ci_low': None, 'ci_high': None},
    }
    if n < 2:
        result['reason'] = 'fewer_than_two_items'
    elif repeats is None:
        result['reason'] = 'unequal_repeats'
    elif repeats < 2:
        result['reason'] = 'fewer_than_two_repeats'
    if result['reason'] is not None:
        return result

    # Integer sums keep every estimate an exact fraction until the final float.
    total = sum(successes)
    squares = sum(count * count for count in successes)
    mean = Fraction(total, n * repeats)
    within = Fraction(repeats * total - squares, n * repeats * (repeats - 1))
    item_mean_variance = Fraction(n * squares - total * total, n * (n - 1) * repeats * repeats)
    raw_between = item_mean_variance - within / repeats
    between = max(raw_between, Fraction(0))
    spread = between + within
    runs = n * repeats
    rng = random.Random(seed)
    means = [sum(successes[rng.randrange(n)] for _ in range(n)) / runs for _ in range(resamples)]
    ci_low, ci_high = _percentile_ci(means, confidence)
    result.update({
        'computed': True,
        'reason': None if spread else 'zero_total_variance',
        'mean': float(mean),
        'within_item_variance': float(within),
        'between_item_variance': float(between),
        'between_item_variance_raw': float(raw_between),
        'between_item_variance_truncated': raw_between < 0,
        'variance_of_mean': float((between + within / repeats) / n),
        'icc': float(between / spread) if spread else None,
    })
    result['bootstrap'].update({'ci_low': ci_low, 'ci_high': ci_high})
    return result


def cross_fit_two_fold(
    items: Sequence[dict],
    fit_fn: Callable[[list[dict]], object],
    score_fn: Callable[[object, dict], float],
    *,
    id_key: str = 'id',
    seed: int = 1707,
) -> dict:
    """Deterministic SHA-256 two-fold cross-fitting for threshold or weight evaluation.

    Partitions ``items`` into two balanced folds by SHA-256(f"{seed}:{item[id_key]}")
    order (alternating index parity). Fits ``fit_fn`` on fold 1 and scores fold 0,
    then fits ``fit_fn`` on fold 0 and scores fold 1 so no item is scored by a model
    fit on itself. Descriptive only; Python standard library only.
    """
    if not isinstance(items, (list, tuple)) or len(items) < 2:
        raise ValueError('cross_fit_two_fold requires a sequence of at least 2 items')
    if not callable(fit_fn) or not callable(score_fn):
        raise ValueError('fit_fn and score_fn must be callable')
    if type(id_key) is not str or not id_key.strip():
        raise ValueError('id_key must be a non-empty string')
    if type(seed) is not int:
        raise ValueError('seed must be an integer')

    seen: set[str] = set()
    validated: list[dict] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f'items[{idx}] must be a dict')
        item_id = item.get(id_key)
        if type(item_id) is not str or not item_id.strip() or item_id in seen:
            raise ValueError(f'items[{idx}][{id_key!r}] must be a unique non-empty string')
        seen.add(item_id)
        validated.append(item)

    ordered = sorted(
        validated,
        key=lambda row: (hashlib.sha256(f'{seed}:{row[id_key]}'.encode('utf-8')).hexdigest(), row[id_key]),
    )
    fold_0 = [row for idx, row in enumerate(ordered) if idx % 2 == 0]
    fold_1 = [row for idx, row in enumerate(ordered) if idx % 2 == 1]

    model_for_0 = fit_fn(list(fold_1))
    model_for_1 = fit_fn(list(fold_0))

    fold_of: dict[str, int] = {}
    score_of: dict[str, float] = {}
    fold_scores: list[list[float]] = [[], []]
    for fold_idx, (eval_fold, model) in enumerate(((fold_0, model_for_0), (fold_1, model_for_1))):
        for row in eval_fold:
            raw = score_fn(model, row)
            if type(raw) not in (int, float) or not math.isfinite(raw):
                raise ValueError('score_fn must return finite numeric scores')
            val = float(raw)
            item_id = row[id_key]
            fold_of[item_id] = fold_idx
            score_of[item_id] = val
            fold_scores[fold_idx].append(val)

    per_item = [
        {'id': row[id_key], 'fold': fold_of[row[id_key]], 'score': score_of[row[id_key]]}
        for row in validated
    ]
    all_scores = [row['score'] for row in per_item]
    return {
        'method': CROSS_FIT_METHOD,
        'seed': seed,
        'item_count': len(validated),
        'fold_sizes': [len(fold_0), len(fold_1)],
        'fold_means': [math.fsum(scores) / len(scores) for scores in fold_scores],
        'overall_mean': math.fsum(all_scores) / len(all_scores),
        'per_item': per_item,
    }


def _check_finite_numbers(values, name: str, *, min_len: int = 1) -> list[float]:
    if not isinstance(values, (list, tuple)) or len(values) < min_len:
        raise ValueError(f'{name} must be a list or tuple with at least {min_len} finite numbers')
    msg = f'{name} must contain only finite real numbers'
    return [_as_finite_float(val, msg) for val in values]


def holm_bonferroni_adjust(p_values, *, alpha: float = 0.05) -> dict:
    """Holm (1979) step-down sequentially rejective FWER adjustment (stdlib only).

    Accepts a non-empty sequence of p-values or a dict mapping non-empty labels
    to p-values in [0, 1]. Returns adjusted p-values and rejection indicators in
    original order. Descriptive multiplicity summary; never turns into a gate.
    """
    if type(alpha) is not float or not math.isfinite(alpha) or not 0.0 < alpha < 1.0:
        raise ValueError('alpha must be a finite float strictly between 0 and 1')
    if isinstance(p_values, dict):
        if not p_values or len(p_values) > HOLM_MAX_HYPOTHESES:
            raise ValueError(f'p_values must have between 1 and {HOLM_MAX_HYPOTHESES} entries')
        labels: list[str] = []
        raw_list: list[float] = []
        for label, val in p_values.items():
            if type(label) is not str or not label.strip():
                raise ValueError('p_values dict keys must be non-empty strings')
            if type(val) not in (int, float) or not math.isfinite(val) or not 0.0 <= val <= 1.0:
                raise ValueError('p-values must be finite numbers in [0, 1]')
            labels.append(label)
            raw_list.append(float(val))
    elif isinstance(p_values, (list, tuple)):
        if not p_values or len(p_values) > HOLM_MAX_HYPOTHESES:
            raise ValueError(f'p_values must have between 1 and {HOLM_MAX_HYPOTHESES} entries')
        labels = [str(i) for i in range(len(p_values))]
        raw_list = []
        for val in p_values:
            if type(val) not in (int, float) or not math.isfinite(val) or not 0.0 <= val <= 1.0:
                raise ValueError('p-values must be finite numbers in [0, 1]')
            raw_list.append(float(val))
    else:
        raise ValueError('p_values must be a non-empty list, tuple, or dict')

    m = len(raw_list)
    order = sorted(range(m), key=lambda idx: (raw_list[idx], idx))
    adjusted = [0.0] * m
    ranks = [0] * m
    running_max = 0.0
    for step, idx in enumerate(order):
        scaled = (m - step) * raw_list[idx]
        if scaled > running_max:
            running_max = scaled
        adj = 1.0 if running_max > 1.0 else running_max
        adjusted[idx] = adj
        ranks[idx] = step + 1

    items = [
        {
            'label': labels[i],
            'raw_p': raw_list[i],
            'adjusted_p': adjusted[i],
            'rejected': adjusted[i] <= alpha,
            'rank': ranks[i],
        }
        for i in range(m)
    ]
    return {
        'schema': HOLM_BONFERRONI_SCHEMA,
        'method': HOLM_BONFERRONI_METHOD,
        'alpha': alpha,
        'hypothesis_count': m,
        'rejected_count': sum(1 for item in items if item['rejected']),
        'unadjusted_rejected_count': sum(1 for val in raw_list if val <= alpha),
        'items': items,
    }


def ppi_pp_mean_ci(
    gold_labels,
    gold_predictions,
    unlabeled_predictions,
    *,
    confidence: float = 0.95,
    power_tuning: bool = True,
    lam: float | None = None,
) -> dict:
    """PPI++ power-tuned prediction-powered mean estimator and asymptotic normal CI.

    Implements the closed-form PPI++ mean estimator of Angelopoulos, Duchi & Zrnic
    (arXiv:2311.01453v2; Science 2023 doi:10.1126/science.adi6000) using only the
    Python standard library. Combines a small gold-labeled sample (Y, f(X)) with a
    larger unlabeled sample of proxy/model predictions f(X_unlabeled). When proxy
    variance is zero, power tuning sets lambda = 0 and reduces to the classical
    labeled-only estimator. Descriptive only; sets small_sample_warning when n < 30.
    """
    y_gold = _check_finite_numbers(gold_labels, 'gold_labels', min_len=2)
    f_gold = _check_finite_numbers(gold_predictions, 'gold_predictions', min_len=2)
    if len(y_gold) != len(f_gold):
        raise ValueError('gold_labels and gold_predictions must have identical lengths')
    f_unlab = _check_finite_numbers(unlabeled_predictions, 'unlabeled_predictions', min_len=2)
    alpha = confidence_alpha(confidence)
    if type(power_tuning) is not bool:
        raise ValueError('power_tuning must be a bool')
    if lam is not None:
        if power_tuning:
            raise ValueError('specify either power_tuning=True or an explicit lam, not both')
        if type(lam) not in (int, float) or not math.isfinite(lam):
            raise ValueError('lam must be a finite real number')
        lam_val = float(lam)
    else:
        lam_val = 1.0

    n = len(y_gold)
    N = len(f_unlab)
    try:
        y_bar = math.fsum(y_gold) / n
        f_bar = math.fsum(f_gold) / n
        f_tilde_bar = math.fsum(f_unlab) / N

        var_y = math.fsum((y - y_bar) ** 2 for y in y_gold) / (n - 1)
        var_f_tilde = math.fsum((f - f_tilde_bar) ** 2 for f in f_unlab) / (N - 1)
        cov_yf = math.fsum((y - y_bar) * (f - f_bar) for y, f in zip(y_gold, f_gold)) / (n - 1)

        if power_tuning:
            all_f = f_gold + f_unlab
            all_f_bar = math.fsum(all_f) / (n + N)
            var_f_all = math.fsum((f - all_f_bar) ** 2 for f in all_f) / (n + N - 1)
            if var_f_all > 0.0:
                lam_hat = cov_yf / ((1.0 + n / N) * var_f_all)
            else:
                lam_hat = 0.0
        else:
            lam_hat = lam_val

        rectifiers = [y - lam_hat * f for y, f in zip(y_gold, f_gold)]
        rect_bar = math.fsum(rectifiers) / n
        var_rect = math.fsum((r - rect_bar) ** 2 for r in rectifiers) / (n - 1)

        theta_hat = lam_hat * f_tilde_bar + rect_bar
        se_ppi = math.sqrt(max(0.0, (lam_hat ** 2) * var_f_tilde / N + var_rect / n))
        se_cls = math.sqrt(max(0.0, var_y / n))
        z = NormalDist().inv_cdf(1.0 - alpha / 2.0)

        ci_low = theta_hat - z * se_ppi
        ci_high = theta_hat + z * se_ppi
        cls_low = y_bar - z * se_cls
        cls_high = y_bar + z * se_cls
        width_ratio = (se_ppi / se_cls) if se_cls > 0.0 else (1.0 if se_ppi == 0.0 else None)
    except OverflowError as exc:
        raise ValueError('numeric overflow in ppi_pp_mean_ci inputs') from exc

    if not all(
        math.isfinite(val)
        for val in (lam_hat, theta_hat, se_ppi, ci_low, ci_high, y_bar, se_cls, cls_low, cls_high)
    ) or (width_ratio is not None and not math.isfinite(width_ratio)):
        raise ValueError('non-finite intermediate value in ppi_pp_mean_ci')

    return {
        'schema': PPI_PP_SCHEMA,
        'method': PPI_PP_METHOD,
        'confidence': confidence,
        'power_tuning': power_tuning,
        'lambda_hat': lam_hat,
        'n_labeled': n,
        'n_unlabeled': N,
        'point_estimate': theta_hat,
        'std_error': se_ppi,
        'ci_low': ci_low,
        'ci_high': ci_high,
        'classical_mean': y_bar,
        'classical_std_error': se_cls,
        'classical_ci_low': cls_low,
        'classical_ci_high': cls_high,
        'ci_width_ratio': width_ratio,
        'small_sample_warning': n < 30,
        'caveat': 'asymptotic_normal_ci_descriptive_only',
    }


def _log_jeffreys_e_value(successes: int, trials: int, p0: float) -> float:
    """Exact log Jeffreys Beta(1/2, 1/2) mixture e-value log(B(k+1/2, n-k+1/2) / (B(1/2, 1/2) * p0^k * (1-p0)^(n-k)))."""
    if trials == 0:
        return 0.0
    if p0 <= 0.0:
        return float('inf') if successes > 0 else (
            math.lgamma(0.5) + math.lgamma(trials + 0.5) - math.lgamma(trials + 1.0)
            - (2.0 * math.lgamma(0.5) - math.lgamma(1.0))
        )
    if p0 >= 1.0:
        return float('inf') if successes < trials else (
            math.lgamma(trials + 0.5) + math.lgamma(0.5) - math.lgamma(trials + 1.0)
            - (2.0 * math.lgamma(0.5) - math.lgamma(1.0))
        )
    log_beta_post = math.lgamma(successes + 0.5) + math.lgamma(trials - successes + 0.5) - math.lgamma(trials + 1.0)
    log_beta_prior = 2.0 * math.lgamma(0.5) - math.lgamma(1.0)  # log(pi)
    log_null = successes * math.log(p0) + (trials - successes) * math.log1p(-p0)
    return log_beta_post - log_beta_prior - log_null


def _jeffreys_confidence_sequence(successes: int, trials: int, alpha: float) -> tuple[float, float]:
    """Invert the Jeffreys Beta(1/2, 1/2) e-value via bisection: {p in [0, 1] : log E_n(p) < log(1/alpha)}."""
    if trials == 0:
        return 0.0, 1.0
    threshold = -math.log(alpha)
    p_hat = successes / trials

    # Lower endpoint: log E_n(p) is strictly decreasing on (0, p_hat]
    if successes == 0 or _log_jeffreys_e_value(successes, trials, 0.0) < threshold:
        lo = 0.0
    else:
        left, right = 0.0, p_hat
        for _ in range(80):
            mid = 0.5 * (left + right)
            if _log_jeffreys_e_value(successes, trials, mid) >= threshold:
                left = mid
            else:
                right = mid
        lo = left

    # Upper endpoint: log E_n(p) is strictly increasing on [p_hat, 1)
    if successes == trials or _log_jeffreys_e_value(successes, trials, 1.0) < threshold:
        hi = 1.0
    else:
        left, right = p_hat, 1.0
        for _ in range(80):
            mid = 0.5 * (left + right)
            if _log_jeffreys_e_value(successes, trials, mid) >= threshold:
                right = mid
            else:
                left = mid
        hi = right

    return lo, hi


def jeffreys_beta_e_value(
    successes: int,
    trials: int,
    *,
    null_rate: float = 0.5,
    alpha: float = 0.05,
) -> dict:
    """Anytime-valid Jeffreys Beta(1/2, 1/2) mixture e-value and confidence sequence (stdlib only).

    Implements the Beta(1/2, 1/2) mixture martingale for i.i.d. Bernoulli(p)
    observations under optional stopping (Grunwald, de Heide & Koolen 2024,
    doi:10.1093/jrsssb/qkae011; Ramdas et al. 2023, doi:10.1214/23-sts894;
    Howard et al. 2021, doi:10.1214/20-aos1991). Uses ``math.lgamma`` so
    intermediate values stay finite even for large trial counts. Descriptive
    uncertainty summary; never turns into a gate.
    """
    if type(successes) is not int or type(trials) is not int:
        raise ValueError('successes and trials must be integers')
    if trials < 0 or successes < 0 or successes > trials:
        raise ValueError('require 0 <= successes <= trials')
    if type(null_rate) not in (int, float) or not math.isfinite(null_rate) or not 0.0 < null_rate < 1.0:
        raise ValueError('null_rate must be a finite real number strictly between 0 and 1')
    if type(alpha) not in (int, float) or not math.isfinite(alpha) or not 0.0 < alpha < 1.0:
        raise ValueError('alpha must be a finite real number strictly between 0 and 1')

    p0 = float(null_rate)
    alpha_f = float(alpha)
    log_e = _log_jeffreys_e_value(successes, trials, p0)
    overflow = log_e >= 700.0
    e_val = float('inf') if overflow else math.exp(log_e)
    anytime_p = 1.0 if log_e <= 0.0 else math.exp(-log_e)
    threshold = 1.0 / alpha_f
    cs_low, cs_high = _jeffreys_confidence_sequence(successes, trials, alpha_f)
    return {
        'schema': JEFFREYS_E_VALUE_SCHEMA,
        'method': JEFFREYS_E_VALUE_METHOD,
        'successes': successes,
        'trials': trials,
        'observed_rate': (successes / trials) if trials > 0 else None,
        'null_rate': p0,
        'alpha': alpha_f,
        'log_e_value': log_e,
        'e_value': e_val,
        'e_value_overflow': overflow,
        'anytime_p_value': min(1.0, anytime_p),
        'threshold': threshold,
        'rejected_at_alpha': log_e >= -math.log(alpha_f),
        'cs_low': cs_low,
        'cs_high': cs_high,
        'caveat': 'anytime_valid_bernoulli_mixture_descriptive_only',
    }


def sequential_e_process(
    observations,
    *,
    null_rate: float = 0.5,
    alpha: float = 0.05,
) -> dict:
    """Running Jeffreys Beta(1/2, 1/2) e-process and running-intersection confidence sequence.

    ``final['cs_low']`` / ``final['cs_high']`` give the pointwise Ville confidence set
    ``C_n = {p : E_n(p) < 1/alpha}`` at the final sample size ``n``; ``intersection_cs_low``
    and ``intersection_cs_high`` give the monotonically shrinking running-intersection
    confidence sequence ``bigcap_{t=1}^n C_t`` (dual to ``ever_rejected_at_alpha``).
    Note: ``max_e_value`` and ``final['e_value']`` may be ``float('inf')`` when
    ``log_e >= 700.0`` (signaled by ``e_value_overflow: True``); strict JSON callers
    (``allow_nan=False``) should serialize ``max_log_e_value`` / ``log_e_value`` instead.
    """
    if not isinstance(observations, (list, tuple)) or len(observations) > E_PROCESS_MAX_OBSERVATIONS:
        raise ValueError(f'observations must be a list or tuple of at most {E_PROCESS_MAX_OBSERVATIONS} outcomes')
    if type(null_rate) not in (int, float) or not math.isfinite(null_rate) or not 0.0 < null_rate < 1.0:
        raise ValueError('null_rate must be a finite real number strictly between 0 and 1')
    if type(alpha) not in (int, float) or not math.isfinite(alpha) or not 0.0 < alpha < 1.0:
        raise ValueError('alpha must be a finite real number strictly between 0 and 1')

    p0 = float(null_rate)
    alpha_f = float(alpha)
    log_threshold = -math.log(alpha_f)
    successes = 0
    max_log_e = 0.0
    stopping_time = None
    running_log_e: list[float] = []
    running_lo = 0.0
    running_hi = 1.0

    for step, obs in enumerate(observations, start=1):
        if type(obs) is bool:
            val = 1 if obs else 0
        elif type(obs) is int and obs in (0, 1):
            val = obs
        else:
            raise ValueError('observations must contain only 0, 1, or bool values')
        successes += val
        log_e = _log_jeffreys_e_value(successes, step, p0)
        running_log_e.append(log_e)
        if log_e > max_log_e:
            max_log_e = log_e
        if stopping_time is None and log_e >= log_threshold:
            stopping_time = step
        if running_lo <= running_hi:
            p_hat = successes / step
            need_lo = running_lo < p_hat and (
                running_lo == 0.0
                or _log_jeffreys_e_value(successes, step, running_lo) >= log_threshold
            )
            need_hi = running_hi > p_hat and (
                running_hi == 1.0
                or _log_jeffreys_e_value(successes, step, running_hi) >= log_threshold
            )
            if need_lo or need_hi:
                step_lo, step_hi = _jeffreys_confidence_sequence(successes, step, alpha_f)
                if step_lo > running_lo:
                    running_lo = step_lo
                if step_hi < running_hi:
                    running_hi = step_hi

    final = jeffreys_beta_e_value(successes, len(observations), null_rate=p0, alpha=alpha_f)
    max_overflow = max_log_e >= 700.0
    max_e = float('inf') if max_overflow else math.exp(max_log_e)
    cs_empty = running_lo > running_hi
    return {
        'schema': SEQUENTIAL_E_PROCESS_SCHEMA,
        'method': JEFFREYS_E_VALUE_METHOD,
        'trials': len(observations),
        'successes': successes,
        'null_rate': p0,
        'alpha': alpha_f,
        'max_log_e_value': max_log_e,
        'max_e_value': max_e,
        'e_value_overflow': max_overflow,
        'anytime_p_value': min(1.0, math.exp(-max_log_e) if max_log_e > 0.0 else 1.0),
        'ever_rejected_at_alpha': stopping_time is not None,
        'stopping_time': stopping_time,
        'intersection_cs_low': None if cs_empty else running_lo,
        'intersection_cs_high': None if cs_empty else running_hi,
        'intersection_cs_empty': cs_empty,
        'final': final,
        'running_log_e_values': running_log_e,
        'caveat': 'anytime_valid_bernoulli_mixture_descriptive_only',
    }


def _check_nonnegative_numbers(values, name: str, *, expected_len: int | None = None) -> list[float]:
    if not isinstance(values, (list, tuple)):
        raise ValueError(f'{name} must be a list or tuple of non-negative finite numbers')
    if expected_len is not None and len(values) != expected_len:
        raise ValueError(f'{name} must have length {expected_len}')
    msg = f'{name} must contain only non-negative finite real numbers'
    out: list[float] = []
    for val in values:
        num = _as_finite_float(val, msg)
        if num < 0:
            raise ValueError(msg)
        out.append(num)
    return out


def paired_tost_equivalence(
    baseline,
    improved,
    *,
    margin: float = 0.10,
    alpha: float = 0.05,
    resamples: int = 2000,
    seed: int = 1707,
    baseline_costs=None,
    improved_costs=None,
) -> dict:
    """Schuirmann (1987) TOST paired equivalence test with optional equivalence-gated HarnessTax cost ratio.

    Implements the paired-bootstrap equivalence rule used in HarnessTax (Pan et al.,
    arXiv:2612.05657v1 Section 3): two configurations are declared equivalent within
    ``+-margin`` at level ``alpha`` when the two-sided ``(1 - 2*alpha)`` task-paired
    percentile bootstrap CI of ``mean(improved - baseline)`` lies strictly inside
    ``(-margin, +margin)`` (e.g., ``alpha=0.05`` yields the 90% CI).

    When ``baseline_costs`` and ``improved_costs`` are both provided, computes the
    expensive-over-cheaper mean cost ratio and exposes ``harness_tax`` ONLY when
    equivalence holds and both mean costs are strictly positive; otherwise
    ``harness_tax`` is ``None`` with an explicit withholding status. Descriptive only;
    never turns into an automated gate.
    """
    delta = paired_differences(baseline, improved)
    margin_f = _as_finite_float(margin, 'margin must be a finite positive real number')
    if margin_f <= 0.0:
        raise ValueError('margin must be a finite positive real number')
    if type(alpha) is not float or not math.isfinite(alpha) or not 0.0 < alpha < 0.25:
        raise ValueError('alpha must be a float strictly between 0 and 0.25')
    if type(resamples) is not int or not 100 <= resamples <= 20000:
        raise ValueError('resamples must be an integer between 100 and 20000')
    if type(seed) is not int:
        raise ValueError('seed must be an integer')

    alpha_frac = Fraction(repr(alpha))
    ci_level_frac = 1 - 2 * alpha_frac
    if not Fraction(1, 2) < ci_level_frac < 1:
        raise ValueError('alpha must produce a confidence level strictly between 0.5 and 1')
    ci_level = float(ci_level_frac)
    confidence_alpha(ci_level)

    has_costs = (baseline_costs is not None) or (improved_costs is not None)
    if has_costs:
        if baseline_costs is None or improved_costs is None:
            raise ValueError('baseline_costs and improved_costs must either both be provided or both omitted')
        b_costs = _check_nonnegative_numbers(baseline_costs, 'baseline_costs', expected_len=len(delta))
        c_costs = _check_nonnegative_numbers(improved_costs, 'improved_costs', expected_len=len(delta))
    else:
        b_costs = c_costs = None

    n = len(delta)
    if n == 0:
        result = {
            'schema': TOST_EQUIVALENCE_SCHEMA,
            'method': TOST_EQUIVALENCE_METHOD,
            'paired_count': 0,
            'margin': margin_f,
            'alpha': alpha,
            'ci_level': ci_level,
            'resamples': resamples,
            'seed': seed,
            'mean_delta': None,
            'ci_low': None,
            'ci_high': None,
            'equivalent': False,
            'status': 'empty_pairs',
            'bootstrap_tail_below_neg_margin': None,
            'bootstrap_tail_above_pos_margin': None,
            'caveat': 'descriptive_only_never_gate',
        }
        if has_costs:
            result['cost_comparison'] = {
                'baseline_mean_cost': None,
                'improved_mean_cost': None,
                'raw_cost_ratio': None,
                'expensive_over_cheaper_ratio': None,
                'more_expensive_arm': None,
                'ratio_confidence': 0.95,
                'raw_cost_ratio_ci_low': None,
                'raw_cost_ratio_ci_high': None,
                'ratio_ci_status': 'empty_pairs',
                'harness_tax': None,
                'harness_tax_status': 'withheld_empty',
            }
        return result

    try:
        observed = math.fsum(delta) / n
        if not math.isfinite(observed):
            raise ValueError('non-finite observed delta')
        rng = random.Random(seed)
        delta_means: list[float] = []
        boot_ratios: list[float] = []
        zero_denom_draws = 0

        for _ in range(resamples):
            idxs = [rng.randrange(n) for _ in range(n)]
            d_mean = math.fsum(delta[i] for i in idxs) / n
            if not math.isfinite(d_mean):
                raise ValueError('non-finite bootstrap delta')
            delta_means.append(d_mean)
            if has_costs:
                b_sum = math.fsum(b_costs[i] for i in idxs)
                c_sum = math.fsum(c_costs[i] for i in idxs)
                if not (math.isfinite(b_sum) and math.isfinite(c_sum)):
                    raise ValueError('non-finite bootstrap cost sum')
                if b_sum > 0.0:
                    ratio = c_sum / b_sum
                    if not math.isfinite(ratio):
                        raise ValueError('non-finite bootstrap cost ratio')
                    boot_ratios.append(ratio)
                else:
                    zero_denom_draws += 1
    except OverflowError as exc:
        raise ValueError('numeric overflow in paired_tost_equivalence inputs') from exc

    ci_low, ci_high = _percentile_ci(delta_means, ci_level)
    equivalent = (ci_low > -margin_f) and (ci_high < margin_f)
    below_neg = sum(1 for val in delta_means if val <= -margin_f) / resamples
    above_pos = sum(1 for val in delta_means if val >= margin_f) / resamples

    result = {
        'schema': TOST_EQUIVALENCE_SCHEMA,
        'method': TOST_EQUIVALENCE_METHOD,
        'paired_count': n,
        'margin': margin_f,
        'alpha': alpha,
        'ci_level': ci_level,
        'resamples': resamples,
        'seed': seed,
        'mean_delta': observed,
        'ci_low': ci_low,
        'ci_high': ci_high,
        'equivalent': equivalent,
        'status': 'equivalent' if equivalent else 'not_equivalent',
        'bootstrap_tail_below_neg_margin': below_neg,
        'bootstrap_tail_above_pos_margin': above_pos,
        'caveat': 'descriptive_only_never_gate',
    }

    if has_costs:
        b_mean = math.fsum(b_costs) / n
        c_mean = math.fsum(c_costs) / n
        raw_ratio = (c_mean / b_mean) if b_mean > 0.0 else None
        min_cost = min(b_mean, c_mean)
        max_cost = max(b_mean, c_mean)
        exp_over_cheap = (max_cost / min_cost) if min_cost > 0.0 else None
        if raw_ratio is not None and not math.isfinite(raw_ratio):
            raise ValueError('non-finite raw cost ratio')
        if exp_over_cheap is not None and not math.isfinite(exp_over_cheap):
            raise ValueError('non-finite cost ratio')
        more_expensive = 'improved' if c_mean > b_mean else ('baseline' if b_mean > c_mean else 'equal')
        if zero_denom_draws == 0 and boot_ratios:
            r_low, r_high = _percentile_ci(boot_ratios, 0.95)
            ratio_ci_status = 'computed'
        else:
            r_low = r_high = None
            ratio_ci_status = 'zero_denominator_resample'
        if not equivalent:
            harness_tax = None
            tax_status = 'withheld_not_equivalent'
        elif exp_over_cheap is None:
            harness_tax = None
            tax_status = 'withheld_zero_cost'
        else:
            harness_tax = exp_over_cheap
            tax_status = 'computed'
        result['cost_comparison'] = {
            'baseline_mean_cost': b_mean,
            'improved_mean_cost': c_mean,
            'raw_cost_ratio': raw_ratio,
            'expensive_over_cheaper_ratio': exp_over_cheap,
            'more_expensive_arm': more_expensive,
            'ratio_confidence': 0.95,
            'raw_cost_ratio_ci_low': r_low,
            'raw_cost_ratio_ci_high': r_high,
            'ratio_ci_status': ratio_ci_status,
            'harness_tax': harness_tax,
            'harness_tax_status': tax_status,
        }
    return result


def _pareto_dominates(
    cost_a: float,
    succ_a: float,
    cost_b: float,
    succ_b: float,
    *,
    minimize_cost: bool,
    maximize_success: bool,
) -> bool:
    """True iff arm A strictly dominates arm B on (cost, success)."""
    c_ge = (cost_a <= cost_b) if minimize_cost else (cost_a >= cost_b)
    s_ge = (succ_a >= succ_b) if maximize_success else (succ_a <= succ_b)
    if not (c_ge and s_ge):
        return False
    c_gt = (cost_a < cost_b) if minimize_cost else (cost_a > cost_b)
    s_gt = (succ_a > succ_b) if maximize_success else (succ_a < succ_b)
    return c_gt or s_gt


def pareto_frontier_stability(
    arms: dict[str, dict],
    *,
    resamples: int = 2000,
    seed: int = 1707,
    minimize_cost: bool = True,
    maximize_success: bool = True,
) -> dict:
    """Task-paired bootstrap stability of the cost-success Pareto frontier (stdlib only).

    Adapts HarnessTax Appendix B.1.10 (Pan et al., arXiv:2612.05657v1): evaluates
    multiple candidate arms on the exact same task list and measures how often each
    arm stays on the non-dominated Pareto frontier across ``resamples`` task-paired
    bootstrap draws. Descriptive uncertainty summary; never turns into a gate.
    """
    if not isinstance(arms, dict) or not 2 <= len(arms) <= MAX_PARETO_ARMS:
        raise ValueError(f'arms must be a dict with between 2 and {MAX_PARETO_ARMS} named entries')
    if type(resamples) is not int or not 100 <= resamples <= 20000:
        raise ValueError('resamples must be an integer between 100 and 20000')
    if type(seed) is not int:
        raise ValueError('seed must be an integer')
    if type(minimize_cost) is not bool or type(maximize_success) is not bool:
        raise ValueError('minimize_cost and maximize_success must be booleans')

    for arm_id in arms:
        if type(arm_id) is not str or not arm_id.strip():
            raise ValueError('arm identifiers must be non-empty strings')
    ordered_ids = sorted(arms)
    task_count: int | None = None
    parsed: dict[str, tuple[list[float], list[float]]] = {}
    for arm_id in ordered_ids:
        spec = arms[arm_id]
        if not isinstance(spec, dict) or set(spec) != {'costs', 'successes'}:
            raise ValueError(f'arms[{arm_id!r}] must contain exactly costs and successes')
        costs = _check_nonnegative_numbers(spec['costs'], f'arms[{arm_id!r}].costs')
        succs = _check_finite_numbers(spec['successes'], f'arms[{arm_id!r}].successes', min_len=1)
        if len(costs) != len(succs):
            raise ValueError(f'arms[{arm_id!r}] costs and successes must have identical lengths')
        if not 1 <= len(costs) <= MAX_PARETO_TASKS:
            raise ValueError(f'task count must be between 1 and {MAX_PARETO_TASKS}')
        if task_count is None:
            task_count = len(costs)
        elif len(costs) != task_count:
            raise ValueError('every arm must have identical task counts')
        parsed[arm_id] = (costs, succs)

    assert task_count is not None
    try:
        obs_means = {
            arm_id: (math.fsum(costs) / task_count, math.fsum(succs) / task_count)
            for arm_id, (costs, succs) in parsed.items()
        }
        if any(not (math.isfinite(c) and math.isfinite(s)) for c, s in obs_means.values()):
            raise ValueError('non-finite arm mean')
    except OverflowError as exc:
        raise ValueError('numeric overflow in pareto_frontier_stability inputs') from exc
    dominated_by: dict[str, list[str]] = {}
    observed_frontier: list[str] = []
    for arm_id in ordered_ids:
        c_i, s_i = obs_means[arm_id]
        doms = [
            other
            for other in ordered_ids
            if other != arm_id
            and _pareto_dominates(
                obs_means[other][0], obs_means[other][1], c_i, s_i,
                minimize_cost=minimize_cost, maximize_success=maximize_success,
            )
        ]
        dominated_by[arm_id] = doms
        if not doms:
            observed_frontier.append(arm_id)

    rng = random.Random(seed)
    frontier_draws = {arm_id: 0 for arm_id in ordered_ids}
    arm_pairs = [(arm_id, parsed[arm_id][0], parsed[arm_id][1]) for arm_id in ordered_ids]

    try:
        for _ in range(resamples):
            idxs = [rng.randrange(task_count) for _ in range(task_count)]
            draw_means = [
                (arm_id, math.fsum(costs[i] for i in idxs) / task_count, math.fsum(succs[i] for i in idxs) / task_count)
                for arm_id, costs, succs in arm_pairs
            ]
            if any(not (math.isfinite(c) and math.isfinite(s)) for _, c, s in draw_means):
                raise ValueError('non-finite bootstrap arm mean')
            for arm_id, c_i, s_i in draw_means:
                if not any(
                    other_id != arm_id
                    and _pareto_dominates(
                        c_j, s_j, c_i, s_i,
                        minimize_cost=minimize_cost, maximize_success=maximize_success,
                    )
                    for other_id, c_j, s_j in draw_means
                ):
                    frontier_draws[arm_id] += 1
    except OverflowError as exc:
        raise ValueError('numeric overflow in pareto_frontier_stability bootstrap') from exc

    return {
        'schema': PARETO_STABILITY_SCHEMA,
        'method': PARETO_STABILITY_METHOD,
        'task_count': task_count,
        'arm_count': len(ordered_ids),
        'resamples': resamples,
        'seed': seed,
        'minimize_cost': minimize_cost,
        'maximize_success': maximize_success,
        'observed_frontier': observed_frontier,
        'arms': [
            {
                'id': arm_id,
                'mean_cost': obs_means[arm_id][0],
                'mean_success': obs_means[arm_id][1],
                'on_observed_frontier': arm_id in observed_frontier,
                'frontier_draws': frontier_draws[arm_id],
                'frontier_rate': frontier_draws[arm_id] / resamples,
                'dominated_by_observed': dominated_by[arm_id],
            }
            for arm_id in ordered_ids
        ],
        'caveat': 'descriptive_only_never_gate',
    }


def _binary_outcome(value) -> int:
    if type(value) is bool:
        return int(value)
    if type(value) is int and value in (0, 1):
        return value
    raise ValueError('outcomes must be bool, 0 or 1')


def _iso_day(value) -> date:
    if (type(value) is not str or len(value) != 10 or value[4] != '-' or value[7] != '-'
            or not (value[:4] + value[5:7] + value[8:]).isascii()
            or not (value[:4] + value[5:7] + value[8:]).isdigit()):
        raise ValueError('dates must be YYYY-MM-DD')
    try:
        return date(int(value[:4]), int(value[5:7]), int(value[8:]))
    except ValueError:
        raise ValueError('dates must be YYYY-MM-DD') from None


def _fix_split(rows: list) -> dict:
    count = len(rows)
    if not count:
        return {'targets': 0, 'reason': 'no_targets'}
    transitions = {f'n{fresh}{before}{after}': 0 for fresh in (0, 1) for before in (0, 1) for after in (0, 1)}
    for fresh, before, after in rows:
        transitions[f'n{fresh}{before}{after}'] += 1
    passed = [sum(row[index] for row in rows) for index in range(3)]
    gained = transitions['n001'] + transitions['n101']
    lost = transitions['n010'] + transitions['n110']
    correction = (passed[2] - passed[1]) / count
    baseline_relative = (passed[2] - passed[0]) / count
    if correction > 0 and baseline_relative > 0:
        reading = 'above_both_references'
    elif correction > 0:
        reading = 'above_uncorrected_only'
    elif baseline_relative > 0:
        reading = 'above_fresh_start_only'
    else:
        reading = 'above_neither_reference'
    tests = {}
    for name, column in (('after_vs_before', 1), ('after_vs_fresh', 0)):
        try:
            tests[name] = exact_paired_sign_flip([row[column] for row in rows], [row[2] for row in rows])
        except ValueError:
            tests[name] = {'reason': 'more_non_zero_pairs_than_exact_enumeration_supports'}
    return {
        'targets': count,
        'acceptance': {'fresh': passed[0] / count, 'before': passed[1] / count, 'after': passed[2] / count},
        'correction_gain': correction,
        'baseline_relative_gain': baseline_relative,
        'transitions': transitions,
        'transition_order': 'fresh,before,after',
        'gained_over_before': gained,
        'lost_from_before': lost,
        'new_success_beyond_both': transitions['n001'],
        'restored_fresh_start_success': transitions['n101'],
        'before_weaker_than_fresh': passed[1] < passed[0],
        'reading': reading,
        'paired_tests': tests,
    }


def fix_transition_report(targets, *, fixed_at=None) -> dict:
    """Score a corrected memory or lesson against its uncorrected version and a fresh start.

    targets is a sequence of mappings, one per target task, each with the
    outcome of that same target under three conditions: fresh (no memory),
    before (the uncorrected memory) and after (the corrected memory). A large
    gain over a weak uncorrected memory can be nothing more than the fresh
    start's own success given back, so the report keeps both references, the
    eight transition counts, and the split of the gain into successes that
    neither reference had and successes the fresh start already had
    (arXiv:2609.34603).

    With fixed_at (YYYY-MM-DD) every target needs observed_at, and the report
    adds the same numbers for targets observed before the correction and from
    its day on. Only the later ones were unseen when the correction was
    written, so that split is the one named as trusted; BioQ's potency_model
    tool scores on a random, a scaffold and a time split and names the time
    split as the one to believe for the same reason. Counts and point
    estimates only: no threshold, no verdict, and one run per cell says
    nothing about repeat-run noise.
    """
    if isinstance(targets, (str, bytes)) or not isinstance(targets, Sequence) or not 1 <= len(targets) <= MAX_FIX_TARGETS:
        raise ValueError(f'targets must be a sequence of 1 to {MAX_FIX_TARGETS} items')
    cutoff = None if fixed_at is None else _iso_day(fixed_at)
    allowed = {'fresh', 'before', 'after', 'observed_at'}
    rows, days = [], []
    for item in targets:
        if not isinstance(item, dict) or not set(item) <= allowed or not {'fresh', 'before', 'after'} <= set(item):
            raise ValueError('each target needs fresh, before and after, and may add observed_at')
        rows.append(tuple(_binary_outcome(item[name]) for name in ('fresh', 'before', 'after')))
        if cutoff is not None and 'observed_at' not in item:
            raise ValueError('fixed_at needs observed_at on every target')
        days.append(_iso_day(item['observed_at']) if 'observed_at' in item else None)
    report = {'schema': FIX_TRANSITIONS_SCHEMA, 'method': FIX_TRANSITIONS_METHOD, 'all_targets': _fix_split(rows)}
    if cutoff is not None:
        report['time_split'] = {
            'fixed_at': fixed_at,
            'before_fix': _fix_split([row for row, day in zip(rows, days) if day < cutoff]),
            'from_fix_on': _fix_split([row for row, day in zip(rows, days) if day >= cutoff]),
            'trusted_split': 'from_fix_on',
        }
    report['caveat'] = 'descriptive_only_never_gate'
    return report


def retention_gate(regimes) -> dict:
    """Choose keep or drop for stale memory per regime from labelled calibration outcomes.

    regimes maps a regime name to {'keep': [...], 'drop': [...]}: the paired
    correctness of the same calibration queries when stale items stay and when
    they are dropped. Wrongly dropping a fact that is still needed cost more
    than wrongly keeping a stale one in arXiv:2611.17338, so drop is chosen
    only where its calibration accuracy is above keep, and a regime with no
    calibration outcomes keeps. The choice is made per regime and before any
    test data is looked at; the caller owns that order.
    """
    if not isinstance(regimes, dict) or not 1 <= len(regimes) <= MAX_RETENTION_REGIMES:
        raise ValueError(f'regimes must be a mapping of 1 to {MAX_RETENTION_REGIMES} names')
    chosen = {}
    for name in sorted(regimes, key=str):
        outcomes = regimes[name]
        if type(name) is not str or not name.strip() or len(name) > 64:
            raise ValueError('regime names must be 1 to 64 characters of text')
        if not isinstance(outcomes, dict) or set(outcomes) != {'keep', 'drop'}:
            raise ValueError('each regime needs exactly keep and drop')
        keep, drop = outcomes['keep'], outcomes['drop']
        if (not isinstance(keep, list) or not isinstance(drop, list) or len(keep) != len(drop)
                or len(keep) > MAX_FIX_TARGETS):
            raise ValueError('keep and drop must be paired lists of the same length')
        keep = [_binary_outcome(value) for value in keep]
        drop = [_binary_outcome(value) for value in drop]
        count = len(keep)
        if not count:
            chosen[name] = {'queries': 0, 'choice': 'keep', 'reason': 'no_calibration_outcomes'}
            continue
        above = sum(drop) > sum(keep)
        chosen[name] = {
            'queries': count,
            'keep_accuracy': sum(keep) / count,
            'drop_accuracy': sum(drop) / count,
            'drop_broke_a_correct_answer': sum(1 for kept, dropped in zip(keep, drop) if kept and not dropped),
            'drop_fixed_a_wrong_answer': sum(1 for kept, dropped in zip(keep, drop) if dropped and not kept),
            'choice': 'drop' if above else 'keep',
            'reason': 'drop_above_keep_on_calibration' if above else 'drop_not_above_keep_on_calibration',
        }
    return {
        'schema': RETENTION_GATE_SCHEMA,
        'method': RETENTION_GATE_METHOD,
        'regimes': chosen,
        'default_without_validation': 'keep',
        'caveat': 'calibration_must_match_deployment_and_be_frozen_before_test',
    }
