"""Approved sensitivity experiments SA1-SA10 for S5.4.

All variants operate on in-memory findings and copied parameter objects; the
primary baseline results and raw findings are never modified.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from .constants import SEVERITY_UNKNOWN_PLACEHOLDER
from .finding_models import Finding, _jsonable
from .scoring import (
    APPROACHES,
    ScoreParameters,
    ScoredFinding,
    ScoringResult,
    score_and_rank,
    score_primary,
)

SA9_MAL_UPLIFT_VALUES: tuple[int, ...] = (25, 30, 40, 50)
SA10_CONTEXT_UPLIFT_VALUES: tuple[int, ...] = (5, 10, 15)


@dataclass
class UnrankedFinding:
    package_path: str
    status: str
    reason: str
    severity_aggregate: float | None
    score: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_path": self.package_path,
            "status": self.status,
            "reason": self.reason,
            "severity_aggregate": self.severity_aggregate,
            "score": self.score,
        }


@dataclass
class SensitivityVariantResult:
    variant_id: str
    analysis: str
    description: str
    parameters: dict[str, Any]
    ranking: list[ScoredFinding] = field(default_factory=list)
    unranked_or_excluded: list[UnrankedFinding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    approach: str = "C"

    def to_dict(self) -> dict[str, Any]:
        return {
            "variant_id": self.variant_id,
            "analysis": self.analysis,
            "description": self.description,
            "approach": self.approach,
            "parameters": _jsonable(self.parameters),
            "ranking": [item.to_dict() for item in self.ranking],
            "unranked_or_excluded": [item.to_dict() for item in self.unranked_or_excluded],
            "counts": dict(self.counts),
        }


@dataclass
class SensitivityAnalysisResult:
    status: str
    baseline_approach: str
    baseline_ranking: list[ScoredFinding]
    variants: list[SensitivityVariantResult]
    counts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "baseline_approach": self.baseline_approach,
            "baseline_ranking": [item.to_dict() for item in self.baseline_ranking],
            "variants": [variant.to_dict() for variant in self.variants],
            "counts": _jsonable(self.counts),
        }


def _all_verified_mean_severity(finding: Finding) -> float | None:
    pool = [
        v.severity_score if v.severity_score is not None else SEVERITY_UNKNOWN_PLACEHOLDER
        for v in finding.verified_vulnerabilities
    ]
    if pool:
        return sum(pool) / len(pool)
    return 0.0 if finding.has_confirmed_malicious else None


def _top_three_mean_severity(finding: Finding) -> float | None:
    values = sorted(
        (v.severity_score for v in finding.verified_vulnerabilities if v.severity_score is not None),
        reverse=True,
    )[:3]
    if not values:
        return None
    return sum(values) / len(values)


def _variant(
    *,
    variant_id: str,
    analysis: str,
    description: str,
    params: ScoreParameters,
    security_findings: list[Finding],
    s_sev_overrides: dict[str, float | None] | None = None,
    excluded_paths: set[str] | None = None,
    unranked_paths: dict[str, UnrankedFinding] | None = None,
) -> SensitivityVariantResult:
    excluded_paths = excluded_paths or set()
    unranked_paths = unranked_paths or {}
    overrides = s_sev_overrides or {}
    included = [
        f for f in security_findings
        if f.package_path not in excluded_paths and f.package_path not in unranked_paths
    ]
    ranking = score_and_rank(
        included,
        approach="C",
        s_sev_overrides={p: v for p, v in overrides.items() if p not in excluded_paths and p not in unranked_paths},
        params=params,
    )
    unranked_or_excluded: list[UnrankedFinding] = []
    for finding in sorted(security_findings, key=lambda f: f.package_path):
        path = finding.package_path
        if path in excluded_paths:
            unranked_or_excluded.append(
                UnrankedFinding(
                    package_path=path,
                    status="excluded_sa5_missing_verified_severity",
                    reason="verified affected vulnerability with no valid parsed severity (CL-3); excluded from scoring comparison, not safe or negative",
                    severity_aggregate=finding.s_sev,
                )
            )
        elif path in unranked_paths:
            unranked_or_excluded.append(unranked_paths[path])
    counts = {
        "baseline_eligible_findings": len(security_findings),
        "ranked_findings": len(ranking),
        "excluded_or_unranked_count": len(unranked_or_excluded),
        "sa5_excluded_count": len(excluded_paths),
        "sa6_missing_severity_count": sum(
            1 for item in unranked_or_excluded if item.status == "unranked_missing_severity"
        ),
        "sa6_unranked_count": sum(
            1 for item in unranked_or_excluded if item.status == "unranked_missing_severity"
        ),
        "saturation_count": sum(1 for item in ranking if item.saturation),
    }
    return SensitivityVariantResult(
        variant_id=variant_id,
        analysis=analysis,
        description=description,
        parameters=params.to_dict(),
        ranking=ranking,
        unranked_or_excluded=unranked_or_excluded,
        counts=counts,
        approach="C",
    )


def run_sensitivity_analysis(
    findings: Iterable[Finding],
    *,
    baseline_scoring: ScoringResult | None = None,
    baseline_approach: str = "C",
) -> SensitivityAnalysisResult:
    all_findings = list(findings)
    security_findings = [f for f in all_findings if f.is_security_finding]
    baseline = baseline_scoring or score_primary(all_findings)
    baseline_ranking = list(baseline.approaches[baseline_approach])
    base = ScoreParameters()

    variants: list[SensitivityVariantResult] = []

    sa1_overrides = {
        f.package_path: _all_verified_mean_severity(f)
        for f in security_findings
    }
    variants.append(
        _variant(
            variant_id="SA1",
            analysis="SA1",
            description="Arithmetic mean of all deduplicated verified affected severities with placeholder 2.0 for missing parsed severity (C1)",
            params=base,
            security_findings=security_findings,
            s_sev_overrides=sa1_overrides,  # type: ignore[arg-type]
        )
    )

    variants.append(
        _variant(
            variant_id="SA2",
            analysis="SA2",
            description="MAL_UPLIFT = 0 vs baseline 40 (C2)",
            params=replace(base, mal_uplift=0.0),
            security_findings=security_findings,
        )
    )

    variants.append(
        _variant(
            variant_id="SA3",
            analysis="SA3",
            description="CONTEXT_UPLIFT_MAX = 0 vs baseline 10 (C3)",
            params=replace(base, context_uplift_max=0.0),
            security_findings=security_findings,
        )
    )

    variants.append(
        _variant(
            variant_id="SA4",
            analysis="SA4",
            description="Depth-aware Score_C_depth with W_depth and CONTEXT_UPLIFT_MAX_DEPTH = 15 (C6)",
            params=replace(base, depth_enabled=True),
            security_findings=security_findings,
        )
    )

    sa5_excluded = {
        f.package_path
        for f in security_findings
        if f.has_verified_vulnerability and not f.has_any_parsed_severity
    }
    variants.append(
        _variant(
            variant_id="SA5",
            analysis="SA5",
            description="Exclude only findings with a verified affected vulnerability but no valid parsed severity; malicious-only findings remain included (C7, CL-3)",
            params=base,
            security_findings=security_findings,
            excluded_paths=sa5_excluded,
        )
    )

    sa6_overrides = {
        f.package_path: _top_three_mean_severity(f)
        for f in security_findings
    }
    sa6_unranked = {
        f.package_path: UnrankedFinding(
            package_path=f.package_path,
            status="unranked_missing_severity",
            reason="no available parsed verified affected severity; severity aggregate and numerical score remain None (A2, C10, U1)",
            severity_aggregate=None,
            score=None,
        )
        for f in security_findings
        if sa6_overrides[f.package_path] is None
    }
    variants.append(
        _variant(
            variant_id="SA6",
            analysis="SA6",
            description="Arithmetic mean of top three available verified affected severities; missing severity remains None and unranked (A2, C10, U1)",
            params=base,
            security_findings=security_findings,
            s_sev_overrides=sa6_overrides,  # type: ignore[arg-type]
            unranked_paths=sa6_unranked,
        )
    )

    variants.append(
        _variant(
            variant_id="SA7",
            analysis="SA7",
            description="Directness weights all 1.0 with /5.0 normalization unchanged (C4)",
            params=replace(base, w_direct=1.0, w_transitive=1.0, w_dep_unknown=1.0),
            security_findings=security_findings,
        )
    )

    variants.append(
        _variant(
            variant_id="SA8",
            analysis="SA8",
            description="Environment weights all 1.0 with /5.0 normalization unchanged (C5)",
            params=replace(base, w_production=1.0, w_development=1.0, w_optional=1.0, w_env_unknown=1.0),
            security_findings=security_findings,
        )
    )

    for value in SA9_MAL_UPLIFT_VALUES:
        variants.append(
            _variant(
                variant_id=f"SA9_MAL_{value}",
                analysis="SA9",
                description=f"MAL_UPLIFT sweep = {value} with CONTEXT_UPLIFT_MAX = 10 fixed (A3)",
                params=replace(base, mal_uplift=float(value), context_uplift_max=10.0),
                security_findings=security_findings,
            )
        )

    for value in SA10_CONTEXT_UPLIFT_VALUES:
        variants.append(
            _variant(
                variant_id=f"SA10_CONTEXT_{value}",
                analysis="SA10",
                description=f"CONTEXT_UPLIFT_MAX sweep = {value} with MAL_UPLIFT = 40 fixed (A4)",
                params=replace(base, context_uplift_max=float(value), mal_uplift=40.0),
                security_findings=security_findings,
            )
        )

    return SensitivityAnalysisResult(
        status="completed",
        baseline_approach=baseline_approach,
        baseline_ranking=baseline_ranking,
        variants=variants,
        counts={
            "baseline_eligible_findings": len(security_findings),
            "variant_count": len(variants),
            "analyses": [f"SA{i}" for i in range(1, 11)],
            "sweeps": {"SA9_MAL_UPLIFT": list(SA9_MAL_UPLIFT_VALUES), "SA10_CONTEXT_UPLIFT": list(SA10_CONTEXT_UPLIFT_VALUES)},
            "approaches": list(APPROACHES),
        },
    )
