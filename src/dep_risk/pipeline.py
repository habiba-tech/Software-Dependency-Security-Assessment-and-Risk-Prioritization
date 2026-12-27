"""End-to-end S5 assessment pipeline integration.

Validates and aligns S1-S4 results, constructs findings, parses and aggregates
severity, calculates A/B/C scores and rankings, runs SA1-SA10 when requested,
and returns structured serializable results. No CLI, CSV export, package
installation/execution, or automatic remediation.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

from .evaluation import compare_rankings, evaluate_rq1, evaluate_rq2, evaluate_rq3
from .finding_builder import FindingAlignmentError, build_findings
from .finding_models import _jsonable
from .scoring import APPROACHES, score_primary
from .sensitivity import run_sensitivity_analysis


def _as_dict(record: Any) -> dict[str, Any]:
    if hasattr(record, "to_dict") and callable(record.to_dict):
        return record.to_dict()
    if is_dataclass(record):
        return asdict(record)
    if isinstance(record, dict):
        return dict(record)
    return {"value": repr(record)}


def _is_valid_s1(validation_result: Any) -> bool:
    status = getattr(validation_result, "status", None) if not isinstance(validation_result, dict) else validation_result.get("status")
    if status is None and not isinstance(validation_result, dict):
        status = getattr(validation_result, "validation_status", None)
    if status is None and isinstance(validation_result, dict):
        status = validation_result.get("validation_status")
    valid_flag = getattr(validation_result, "is_valid", None) if not isinstance(validation_result, dict) else validation_result.get("is_valid")
    return status == "valid" or valid_flag is True


def _failed_result(status: str, errors: list[dict[str, Any]], validation_result: Any = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "assessment_status": status,
        "validation": _jsonable(_as_dict(validation_result)) if validation_result is not None else None,
        "errors": _jsonable(errors),
        "findings": {"status": "not_constructed", "findings": [], "counts": {}},
        "scoring": {"status": "not_computed", "approaches": {a: [] for a in APPROACHES}, "counts": {}},
        "evaluation": {
            "RQ1": {
                "status": "not_evaluated",
                "reason": "no_ground_truth_labels_provided",
                "helper": "evaluate_rq1",
            },
            "RQ2": {"status": "not_computed"},
            "RQ3": {"status": "not_computed"},
        },
        "sensitivity": {"status": "not_computed"},
        "counts": {
            "total_aligned_dependencies": 0,
            "security_findings": 0,
            "ranked_findings": 0,
        },
        "limitations": ["pipeline_stopped_fail_closed_on_invalid_or_conflicting_inputs"],
    }
    return result


def assess_dependencies(
    validation_result: Any,
    parse_result: Any,
    osv_result: Any,
    openssf_result: Any,
    run_sensitivity: bool = True,
) -> dict[str, Any]:
    """Run approved S5 assessment over existing S1-S4 results."""

    input_errors: list[dict[str, Any]] = []
    if not _is_valid_s1(validation_result):
        input_errors.append({"code": "S5_S1_INVALID", "message": "S1 validation result is not valid"})
    parse_status = getattr(parse_result, "status", None) if not isinstance(parse_result, dict) else parse_result.get("status")
    parse_valid = parse_status == "parsed" or (
        getattr(parse_result, "is_valid", None) if not isinstance(parse_result, dict) else parse_result.get("is_valid")
    ) is True
    if not parse_valid:
        input_errors.append({"code": "S5_S2_INVALID", "message": "S2 dependency parse result is not valid"})
    for stage, result in (("S3", osv_result), ("S4", openssf_result)):
        status = getattr(result, "status", None) if not isinstance(result, dict) else result.get("status")
        if status not in ("completed", "completed_with_errors"):
            input_errors.append(
                {"code": f"S5_{stage}_INVALID", "message": f"{stage} enrichment result status is {status!r}"}
            )
    if input_errors:
        return _failed_result("invalid_input", input_errors, validation_result)

    try:
        builder_result = build_findings(parse_result, osv_result, openssf_result)
    except FindingAlignmentError as exc:
        return _failed_result("alignment_failed", [exc.to_dict()], validation_result)

    security_findings = builder_result.security_findings
    scoring_result = score_primary(security_findings)
    baseline_c = scoring_result.approaches["C"]

    rq1 = {
        "status": "not_evaluated",
        "reason": "no_ground_truth_labels_provided",
        "helper": "evaluate_rq1",
        "unknown_cases_policy": "unknown_actual_labels_reported_separately_never_treated_as_negative",
    }
    rq2 = evaluate_rq2(scoring_result)
    rq3 = evaluate_rq3(baseline_c)

    limitations: list[str] = [
        "RQ1 not evaluated: no ground-truth labels were supplied; use evaluate_rq1 with explicit labels",
        "RQ3 remediation coverage and Precision@K not computed: no remediation records or pre-registered manual rubric supplied",
    ]

    if run_sensitivity:
        sensitivity_result = run_sensitivity_analysis(
            security_findings,
            baseline_scoring=scoring_result,
            baseline_approach="C",
        )
        variants: list[dict[str, Any]] = []
        for variant in sensitivity_result.variants:
            metrics = compare_rankings(baseline_c, variant.ranking)
            metrics["excluded_or_unranked_count"] = variant.counts["excluded_or_unranked_count"]
            metrics["sa5_excluded_count"] = variant.counts["sa5_excluded_count"]
            metrics["sa6_missing_severity_count"] = variant.counts["sa6_missing_severity_count"]
            metrics["sa6_unranked_count"] = variant.counts["sa6_unranked_count"]
            variants.append(
                {
                    "variant_id": variant.variant_id,
                    "analysis": variant.analysis,
                    "description": variant.description,
                    "parameters": variant.parameters,
                    "ranking": [item.to_dict() for item in variant.ranking],
                    "unranked_or_excluded": [item.to_dict() for item in variant.unranked_or_excluded],
                    "counts": variant.counts,
                    "evaluation": metrics,
                }
            )
        sensitivity = {
            "status": "completed",
            "baseline_approach": sensitivity_result.baseline_approach,
            "counts": sensitivity_result.counts,
            "variants": variants,
        }
    else:
        sensitivity = {"status": "not_requested"}

    result = {
        "assessment_status": "completed",
        "validation": _jsonable(_as_dict(validation_result)),
        "alignment": builder_result.alignment,
        "findings": builder_result.to_dict(),
        "scoring": scoring_result.to_dict(),
        "evaluation": {
            "RQ1": rq1,
            "RQ2": rq2,
            "RQ3": rq3,
            "primary_baseline_comparison": compare_rankings(baseline_c, baseline_c),
        },
        "sensitivity": sensitivity,
        "counts": {
            **builder_result.counts,
            "ranked_security_findings": len(baseline_c),
            "sensitivity_variants": sensitivity.get("counts", {}).get("variant_count", 0),
        },
        "limitations": limitations,
    }
    return _jsonable(result)
