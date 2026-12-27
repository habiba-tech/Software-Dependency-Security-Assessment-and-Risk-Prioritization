"""Approved severity-anchored bounded uplift primary scoring and ranking (S5.3).

Implements A/B/C formulas, saturation preservation, risk tiers, and the nine
approved tie-breakers without rounding numerical scores before tie-breaking.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from .constants import (
    CONTEXT_UPLIFT_MAX,
    CONTEXT_UPLIFT_MAX_DEPTH,
    MAL_UPLIFT,
    RISK_THRESHOLDS,
    SEVERITY_MAX,
    W_DEP_UNKNOWN,
    W_DEVELOPMENT,
    W_DIRECT,
    W_ENV_UNKNOWN,
    W_OPTIONAL,
    W_PRODUCTION,
    W_TRANSITIVE,
)
from .finding_models import Finding, _jsonable

APPROACHES: tuple[str, ...] = ("A", "B", "C")

DIRECTNESS_ORDER: dict[str, int] = {"direct": 0, "unknown": 1, "transitive": 2}
ENVIRONMENT_ORDER: dict[str, int] = {
    "production": 0,
    "unknown": 1,
    "optional": 2,
    "development": 3,
}


@dataclass(frozen=True)
class ScoreParameters:
    mal_uplift: float = float(MAL_UPLIFT)
    context_uplift_max: float = float(CONTEXT_UPLIFT_MAX)
    context_uplift_max_depth: float = float(CONTEXT_UPLIFT_MAX_DEPTH)
    w_direct: float = W_DIRECT
    w_transitive: float = W_TRANSITIVE
    w_dep_unknown: float = W_DEP_UNKNOWN
    w_production: float = W_PRODUCTION
    w_development: float = W_DEVELOPMENT
    w_optional: float = W_OPTIONAL
    w_env_unknown: float = W_ENV_UNKNOWN
    depth_enabled: bool = False
    context_normalizer: float = 5.0
    depth_normalizer: float = 6.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mal_uplift": self.mal_uplift,
            "context_uplift_max": self.context_uplift_max,
            "context_uplift_max_depth": self.context_uplift_max_depth,
            "w_direct": self.w_direct,
            "w_transitive": self.w_transitive,
            "w_dep_unknown": self.w_dep_unknown,
            "w_production": self.w_production,
            "w_development": self.w_development,
            "w_optional": self.w_optional,
            "w_env_unknown": self.w_env_unknown,
            "depth_enabled": self.depth_enabled,
            "context_normalizer": self.context_normalizer,
            "depth_normalizer": self.depth_normalizer,
        }


@dataclass
class ScoredFinding:
    finding: Finding
    approach: str
    score: float
    pre_cap_score: float
    s_sev: float | None
    u_mal: float
    u_ctx: float
    w_directness: float
    w_scope: float
    w_depth: float
    w_ctx_raw: float
    x_ctx: float
    score_a: float
    score_b: float
    score_b_pre_cap: float
    score_c: float
    score_c_pre_cap: float
    pre_cap_scores: dict[str, float]
    capped_scores: dict[str, float]
    saturation: bool
    tier: str
    rank: int | None = None
    explanation: str = ""
    evidence_status: dict[str, Any] = field(default_factory=dict)

    @property
    def package_path(self) -> str:
        return self.finding.package_path

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_path": self.package_path,
            "package_name": self.finding.package_name,
            "package_version": self.finding.package_version,
            "approach": self.approach,
            "rank": self.rank,
            "score": self.score,
            "pre_cap_score": self.pre_cap_score,
            "pre_cap_scores": dict(self.pre_cap_scores),
            "capped_scores": dict(self.capped_scores),
            "saturation": self.saturation,
            "tier": self.tier,
            "s_sev": self.s_sev,
            "u_mal": self.u_mal,
            "u_ctx": self.u_ctx,
            "w_directness": self.w_directness,
            "w_scope": self.w_scope,
            "w_depth": self.w_depth,
            "w_ctx_raw": self.w_ctx_raw,
            "x_ctx": self.x_ctx,
            "score_a": self.score_a,
            "score_b": self.score_b,
            "score_b_pre_cap": self.score_b_pre_cap,
            "score_c": self.score_c,
            "score_c_pre_cap": self.score_c_pre_cap,
            "explanation": self.explanation,
            "evidence_status": _jsonable(self.evidence_status),
            "verified_vulnerability_count": self.finding.verified_vulnerability_count,
            "directness": self.finding.directness,
            "environment": self.finding.environment,
            "dependency_depth": self.finding.dependency_depth,
            "has_verified_vulnerability": self.finding.has_verified_vulnerability,
            "has_confirmed_malicious": self.finding.has_confirmed_malicious,
            "overall_vulnerability_status": self.finding.overall_vulnerability_status,
            "overall_malicious_status": self.finding.overall_malicious_status,
            "severity_status": self.finding.severity_status,
            "missing_severity_vuln_ids": list(self.finding.missing_severity_vuln_ids),
        }


@dataclass
class ScoringResult:
    status: str
    approaches: dict[str, list[ScoredFinding]]
    parameters: ScoreParameters = field(default_factory=ScoreParameters)
    counts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "parameters": self.parameters.to_dict(),
            "approaches": {a: [item.to_dict() for item in self.approaches[a]] for a in APPROACHES},
            "counts": _jsonable(self.counts),
        }


def risk_tier(score: float) -> str:
    if score >= RISK_THRESHOLDS["critical_min"]:
        return "Critical"
    if score >= RISK_THRESHOLDS["high_min"]:
        return "High"
    if score >= RISK_THRESHOLDS["medium_min"]:
        return "Medium"
    if score >= RISK_THRESHOLDS["low_min"]:
        return "Low"
    return "None"


def directness_weight(directness: str, params: ScoreParameters) -> float:
    if directness == "direct":
        return params.w_direct
    if directness == "transitive":
        return params.w_transitive
    return params.w_dep_unknown


def environment_weight(environment: str, params: ScoreParameters) -> float:
    if environment == "production":
        return params.w_production
    if environment == "development":
        return params.w_development
    if environment == "optional":
        return params.w_optional
    return params.w_env_unknown


def depth_weight(dependency_depth: int | None) -> float:
    return 1.0 if dependency_depth is not None else 0.0


def compute_score_components(
    finding: Finding,
    *,
    s_sev: float | None = None,
    params: ScoreParameters = ScoreParameters(),
) -> dict[str, Any]:
    effective_sev = finding.s_sev if s_sev is None else s_sev
    w_directness = directness_weight(finding.directness, params)
    w_scope = environment_weight(finding.environment, params)
    w_depth = depth_weight(finding.dependency_depth) if params.depth_enabled else 0.0
    w_ctx_raw = w_directness + w_scope
    if params.depth_enabled:
        x_ctx = (w_ctx_raw + w_depth) / params.depth_normalizer
        u_ctx = params.context_uplift_max_depth * x_ctx
    else:
        x_ctx = w_ctx_raw / params.context_normalizer
        u_ctx = params.context_uplift_max * x_ctx
    u_mal = params.mal_uplift if finding.has_confirmed_malicious else 0.0

    if not finding.is_security_finding:
        score_a = score_b = score_c = 0.0
        score_b_pre_cap = score_c_pre_cap = 0.0
        sev_used = 0.0 if effective_sev is None else effective_sev
    else:
        sev_used = 0.0 if effective_sev is None else effective_sev
        score_a = 100.0 * (sev_used / SEVERITY_MAX)
        score_b_pre_cap = score_a + u_mal
        score_b = min(100.0, score_b_pre_cap)
        score_c_pre_cap = score_b + u_ctx
        score_c = min(100.0, score_c_pre_cap)

    pre_cap_scores = {"A": score_a, "B": score_b_pre_cap, "C": score_c_pre_cap}
    capped_scores = {"A": score_a, "B": score_b, "C": score_c}
    evidence_status = {
        "is_security_finding": finding.is_security_finding,
        "has_verified_vulnerability": finding.has_verified_vulnerability,
        "has_confirmed_malicious": finding.has_confirmed_malicious,
        "overall_vulnerability_status": finding.overall_vulnerability_status,
        "overall_malicious_status": finding.overall_malicious_status,
        "severity_status": finding.severity_status,
        "severity_placeholder_applied": finding.severity_placeholder_applied,
        "missing_severity_vuln_ids": list(finding.missing_severity_vuln_ids),
        "verified_vulnerability_count": finding.verified_vulnerability_count,
        "depth_enabled": params.depth_enabled,
    }
    return {
        "s_sev": sev_used,
        "u_mal": u_mal,
        "u_ctx": u_ctx,
        "w_directness": w_directness,
        "w_scope": w_scope,
        "w_depth": w_depth,
        "w_ctx_raw": w_ctx_raw,
        "x_ctx": x_ctx,
        "score_a": score_a,
        "score_b": score_b,
        "score_b_pre_cap": score_b_pre_cap,
        "score_c": score_c,
        "score_c_pre_cap": score_c_pre_cap,
        "pre_cap_scores": pre_cap_scores,
        "capped_scores": capped_scores,
        "evidence_status": evidence_status,
    }


def score_finding(
    finding: Finding,
    approach: str,
    *,
    s_sev: float | None = None,
    params: ScoreParameters = ScoreParameters(),
) -> ScoredFinding:
    if approach not in APPROACHES:
        raise ValueError(f"Unsupported approach: {approach!r}")
    comp = compute_score_components(finding, s_sev=s_sev, params=params)
    score = comp["capped_scores"][approach]
    pre_cap = comp["pre_cap_scores"][approach]
    parts = [
        f"approach={approach}",
        f"S_sev={comp['s_sev']:.1f}",
        f"U_mal={comp['u_mal']:.1f}",
        f"U_ctx={comp['u_ctx']:.4f}",
        f"W_ctx_raw={comp['w_ctx_raw']:.1f}",
        f"X_ctx={comp['x_ctx']:.4f}",
        f"pre_cap={pre_cap:.4f}",
        f"capped={score:.4f}",
        f"tier={risk_tier(score)}",
    ]
    if params.depth_enabled and approach == "C":
        parts.append(f"W_depth={comp['w_depth']:.1f}")
    if pre_cap > 100.0:
        parts.append("saturated_at_100")
    if comp["evidence_status"]["severity_placeholder_applied"]:
        parts.append("missing_verified_severity_placeholder_2.0_applied")
    parts.extend(finding.explanation)
    return ScoredFinding(
        finding=finding,
        approach=approach,
        score=score,
        pre_cap_score=pre_cap,
        s_sev=comp["s_sev"] if finding.is_security_finding else None,
        u_mal=comp["u_mal"],
        u_ctx=comp["u_ctx"],
        w_directness=comp["w_directness"],
        w_scope=comp["w_scope"],
        w_depth=comp["w_depth"],
        w_ctx_raw=comp["w_ctx_raw"],
        x_ctx=comp["x_ctx"],
        score_a=comp["score_a"],
        score_b=comp["score_b"],
        score_b_pre_cap=comp["score_b_pre_cap"],
        score_c=comp["score_c"],
        score_c_pre_cap=comp["score_c_pre_cap"],
        pre_cap_scores=dict(comp["pre_cap_scores"]),
        capped_scores=dict(comp["capped_scores"]),
        saturation=pre_cap > 100.0,
        tier=risk_tier(score),
        explanation="; ".join(parts),
        evidence_status=comp["evidence_status"],
    )


def _rank_sort_key(item: ScoredFinding) -> tuple[Any, ...]:
    finding = item.finding
    return (
        -item.score,
        -item.u_mal,
        -(item.s_sev if item.s_sev is not None else item.score_a),
        -item.u_ctx,
        DIRECTNESS_ORDER.get(finding.directness, 1),
        ENVIRONMENT_ORDER.get(finding.environment, 1),
        -finding.verified_vulnerability_count,
        finding.package_name or "",
        finding.package_version or "",
        finding.package_path,
    )


def rank_scored_findings(items: Iterable[ScoredFinding]) -> list[ScoredFinding]:
    ranked = sorted(items, key=_rank_sort_key)
    return [replace(item, rank=position) for position, item in enumerate(ranked, start=1)]


def score_and_rank(
    findings: Iterable[Finding],
    *,
    approach: str = "C",
    s_sev_overrides: dict[str, float | None] | None = None,
    params: ScoreParameters = ScoreParameters(),
) -> list[ScoredFinding]:
    security_findings = [f for f in findings if f.is_security_finding]
    overrides = s_sev_overrides or {}
    scored = [
        score_finding(
            finding,
            approach,
            s_sev=overrides.get(finding.package_path, finding.s_sev),
            params=params,
        )
        for finding in security_findings
    ]
    return rank_scored_findings(scored)


def score_primary(
    findings: Iterable[Finding],
    *,
    params: ScoreParameters = ScoreParameters(),
) -> ScoringResult:
    all_findings = list(findings)
    security_findings = [f for f in all_findings if f.is_security_finding]
    approaches = {
        approach: score_and_rank(security_findings, approach=approach, params=params)
        for approach in APPROACHES
    }
    counts = {
        "total_findings": len(all_findings),
        "eligible_security_findings": len(security_findings),
        "ineligible_findings": len(all_findings) - len(security_findings),
        "saturation_counts": {
            approach: sum(1 for item in approaches[approach] if item.saturation)
            for approach in APPROACHES
        },
        "tier_counts": {
            approach: {
                tier: sum(1 for item in approaches[approach] if item.tier == tier)
                for tier in ("Critical", "High", "Medium", "Low", "None")
            }
            for approach in APPROACHES
        },
    }
    return ScoringResult(
        status="completed",
        approaches=approaches,
        parameters=params,
        counts=counts,
    )
