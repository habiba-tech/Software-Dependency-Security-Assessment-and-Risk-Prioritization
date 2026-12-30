"""Evaluation metrics and RQ1-RQ3 helpers for S5.5.

Implements C8/CL-4 retention and rank-shift metrics, U2 intersection-only
correlations, U3 missing-rank handling, and approved RQ1/RQ2/RQ3 evaluation
helpers without fabricating ground-truth or remediation results.
"""

from __future__ import annotations

from math import sqrt
from typing import Any, Iterable, Sequence

from .finding_models import _jsonable
from .scoring import APPROACHES, ScoredFinding, ScoringResult

HIGH_OR_ABOVE_TIERS = frozenset({"High", "Critical"})


def _index_by_path(ranking: Sequence[ScoredFinding]) -> dict[str, ScoredFinding]:
    return {item.package_path: item for item in ranking}


def _pearson(x: Sequence[float], y: Sequence[float]) -> float | None:
    if len(x) < 2 or len(x) != len(y):
        return None
    mean_x = sum(x) / len(x)
    mean_y = sum(y) / len(y)
    cov = sum((a - mean_x) * (b - mean_y) for a, b in zip(x, y))
    var_x = sum((a - mean_x) ** 2 for a in x)
    var_y = sum((b - mean_y) ** 2 for b in y)
    if var_x == 0.0 or var_y == 0.0:
        return None
    return cov / sqrt(var_x * var_y)


def _ranked_intersection(
    baseline: Sequence[ScoredFinding],
    variant: Sequence[ScoredFinding],
) -> tuple[list[float], list[float]]:
    """Genuine rank pairs on the U2 intersection; missing ranks are excluded per U1/U3."""

    base_idx = _index_by_path(baseline)
    var_idx = _index_by_path(variant)
    common = sorted(set(base_idx) & set(var_idx))
    pairs = [
        (float(base_idx[p].rank), float(var_idx[p].rank))
        for p in common
        if base_idx[p].rank is not None and var_idx[p].rank is not None
    ]
    return [b for b, _ in pairs], [v for _, v in pairs]


def spearman_correlation(
    baseline: Sequence[ScoredFinding],
    variant: Sequence[ScoredFinding],
) -> float | None:
    """Spearman correlation over genuine ranks on the U2 intersection (U1/U3)."""

    ranks_b, ranks_v = _ranked_intersection(baseline, variant)
    return _pearson(ranks_b, ranks_v)


def kendall_tau_b(
    baseline: Sequence[ScoredFinding],
    variant: Sequence[ScoredFinding],
) -> float | None:
    """Kendall tau-b over genuine ranks on the U2 intersection (U1/U3)."""

    x, y = _ranked_intersection(baseline, variant)
    n = len(x)
    if n < 2:
        return None
    concordant = discordant = ties_x = ties_y = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx = x[i] - x[j]
            dy = y[i] - y[j]
            if dx == 0.0 and dy == 0.0:
                continue
            if dx == 0.0:
                ties_x += 1
                continue
            if dy == 0.0:
                ties_y += 1
                continue
            if dx * dy > 0.0:
                concordant += 1
            else:
                discordant += 1
    denom = sqrt((concordant + discordant + ties_x) * (concordant + discordant + ties_y))
    if denom == 0.0:
        return None
    return (concordant - discordant) / denom


def _top_k_set(ranking: Sequence[ScoredFinding], k: int) -> set[str]:
    return {item.package_path for item in ranking[:k]}


def _jaccard(baseline: Sequence[ScoredFinding], variant: Sequence[ScoredFinding], k: int) -> float | None:
    a = _top_k_set(baseline, k)
    b = _top_k_set(variant, k)
    union = a | b
    if not union:
        return None
    return len(a & b) / len(union)


def compare_rankings(
    baseline: Sequence[ScoredFinding],
    variant: Sequence[ScoredFinding],
    *,
    top_k: int = 5,
) -> dict[str, Any]:
    """Compare baseline and variant rankings per C8, CL-4, U2 and U3."""

    base_idx = _index_by_path(baseline)
    var_idx = _index_by_path(variant)
    baseline_top = list(baseline[:top_k])
    variant_top = list(variant[:top_k])
    denominator = len(baseline_top)

    retained = [item.package_path for item in baseline_top if item.package_path in _top_k_set(variant, top_k)]
    high_retained = [
        item.package_path
        for item in baseline_top
        if item.package_path in _top_k_set(variant, top_k)
        and var_idx[item.package_path].tier in HIGH_OR_ABOVE_TIERS
    ]

    rank_displacements: dict[str, int | None] = {}
    for item in baseline_top:
        variant_item = var_idx.get(item.package_path)
        if variant_item is None or variant_item.rank is None or item.rank is None:
            rank_displacements[item.package_path] = None
        else:
            rank_displacements[item.package_path] = abs(item.rank - variant_item.rank)
    present_displacements = [d for d in rank_displacements.values() if d is not None]
    missing_top_k = len(rank_displacements) - len(present_displacements)

    base_paths = set(base_idx)
    var_paths = set(var_idx)
    intersection = base_paths & var_paths
    excluded_count = len(base_paths ^ var_paths)
    intersection_displacements = [
        abs(base_idx[p].rank - var_idx[p].rank)
        for p in sorted(intersection)
        if base_idx[p].rank is not None and var_idx[p].rank is not None
    ]
    tier_changes = [
        {
            "package_path": p,
            "baseline_tier": base_idx[p].tier,
            "variant_tier": var_idx[p].tier,
        }
        for p in sorted(intersection)
        if base_idx[p].tier != var_idx[p].tier
    ]

    return {
        "comparison_approach": "C",
        "baseline_finding_count": len(baseline),
        "variant_finding_count": len(variant),
        "baseline_top_k_size": denominator,
        "Retention@5": (len(retained) / denominator) if denominator else None,
        "HighRetention@5": (len(high_retained) / denominator) if denominator else None,
        "MeanRankShift@5": (sum(present_displacements) / len(present_displacements)) if (present_displacements and missing_top_k == 0) else None,
        "MaxRankShift@5": max(present_displacements) if (present_displacements and missing_top_k == 0) else None,
        "MissingBaselineTop5Count": missing_top_k,
        "RankDisplacements@5": dict(sorted(rank_displacements.items())),
        "RetainedBaselineTop5": sorted(retained),
        "HighRetainedBaselineTop5": sorted(high_retained),
        "Top5Overlap": (len(retained) / denominator) if denominator else None,
        "Top10Overlap": (len(_top_k_set(baseline, 10) & _top_k_set(variant, 10)) / len(baseline[:10])) if baseline[:10] else None,
        "Jaccard@5": _jaccard(baseline, variant, 5),
        "Jaccard@10": _jaccard(baseline, variant, 10),
        "Spearman": spearman_correlation(baseline, variant),
        "KendallTauB": kendall_tau_b(baseline, variant),
        "IntersectionCount": len(intersection),
        "BaselineOnlyCount": len(base_paths - var_paths),
        "VariantOnlyCount": len(var_paths - base_paths),
        "ExcludedFromComparisonCount": excluded_count,
        "MeanRankDisplacementIntersection": (sum(intersection_displacements) / len(intersection_displacements)) if intersection_displacements else None,
        "MaxRankDisplacementIntersection": max(intersection_displacements) if intersection_displacements else None,
        "TierChangeCount": len(tier_changes),
        "TierChanges": tier_changes,
        "BaselineSaturationCount": sum(1 for item in baseline if item.saturation),
        "VariantSaturationCount": sum(1 for item in variant if item.saturation),
        "CorrelationRankSource": "full_ranking_positions_on_intersection",
    }


def evaluate_rq1(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compute RQ1 detection metrics with unknown labels reported separately."""

    rows = list(records)
    true_positive = false_positive = true_negative = false_negative = unknown = 0
    for row in rows:
        actual = row.get("actual")
        predicted = row.get("predicted")
        if actual is None or not isinstance(actual, bool):
            unknown += 1
            continue
        if predicted is True and actual is True:
            true_positive += 1
        elif predicted is True and actual is False:
            false_positive += 1
        elif predicted is False and actual is False:
            true_negative += 1
        else:
            false_negative += 1
    precision = true_positive / (true_positive + false_positive) if (true_positive + false_positive) else None
    recall = true_positive / (true_positive + false_negative) if (true_positive + false_negative) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision is not None and recall is not None and (precision + recall) > 0) else None
    false_positive_rate = false_positive / (false_positive + true_negative) if (false_positive + true_negative) else None
    return {
        "status": "evaluated",
        "label_policy": "unknown_actual_labels_excluded_from_positive_and_negative_denominators",
        "total_records": len(rows),
        "known_label_count": true_positive + false_positive + true_negative + false_negative,
        "unknown_count": unknown,
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "false_negative": false_negative,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": false_positive_rate,
    }


def evaluate_rq2(scoring_result: ScoringResult) -> dict[str, Any]:
    """Compare A, B and C over the same eligible finding set."""

    approaches = scoring_result.approaches
    finding_sets = {a: {item.package_path for item in approaches[a]} for a in APPROACHES}
    common = set.intersection(*finding_sets.values()) if APPROACHES else set()
    union = set.union(*finding_sets.values()) if APPROACHES else set()
    comparisons = {}
    for left, right in (("A", "B"), ("A", "C"), ("B", "C")):
        key = f"{left}_vs_{right}"
        comparisons[key] = {
            "left_approach": left,
            "right_approach": right,
            **compare_rankings(approaches[left], approaches[right]),
        }
    return {
        "status": "evaluated",
        "same_findings_across_approaches": common == union,
        "common_finding_count": len(common),
        "excluded_from_comparison_count": len(union - common),
        "comparisons": comparisons,
    }


def evaluate_rq3(
    ranking: Sequence[ScoredFinding],
    *,
    rubric: dict[str, bool] | set[str] | None = None,
    remediation_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute explanation completeness, evidence breakdown and remediation coverage."""

    items = list(ranking)
    limitations: list[str] = []
    required_fields = ("s_sev", "u_mal", "u_ctx", "evidence_status", "explanation")
    complete = 0
    breakdown = {
        "verified_vulnerability_only": 0,
        "confirmed_malicious_only": 0,
        "both": 0,
        "none": 0,
    }
    for item in items:
        data = item.to_dict()
        if all(data.get(field) not in (None, "", {}) for field in required_fields):
            complete += 1
        category = (
            "both" if item.finding.has_verified_vulnerability and item.finding.has_confirmed_malicious
            else "verified_vulnerability_only" if item.finding.has_verified_vulnerability
            else "confirmed_malicious_only" if item.finding.has_confirmed_malicious
            else "none"
        )
        breakdown[category] += 1

    precision_at_k: dict[str, float | None] = {}
    if rubric is None:
        limitations.append("no_pre_registered_manual_rubric_provided:Precision@K_not_computed")
        precision_at_k = {"Precision@5": None, "Precision@10": None}
    else:
        relevant = {key for key, value in rubric.items() if value} if isinstance(rubric, dict) else set(rubric)
        for k in (5, 10):
            top = [item.package_path for item in items[:k]]
            precision_at_k[f"Precision@{k}"] = (sum(1 for p in top if p in relevant) / len(top)) if top else None

    remediation_coverage = None
    verified_fixed_version_count = None
    if remediation_records is None:
        limitations.append("no_remediation_records_provided:remediation_coverage_not_computed")
    else:
        verified_fixed_version_count = sum(
            1
            for item in items
            if remediation_records.get(item.package_path, {}).get("fixed_version_verified") is True
        )
        remediation_coverage = (verified_fixed_version_count / len(items)) if items else None

    return {
        "status": "evaluated",
        "findings_evaluated": len(items),
        "explanation_completeness": (complete / len(items)) if items else None,
        "explanation_complete_count": complete,
        "evidence_breakdown": breakdown,
        "remediation_coverage": remediation_coverage,
        "fixed_version_verified_count": verified_fixed_version_count,
        "precision_at_k": precision_at_k,
        "limitations": limitations,
    }
