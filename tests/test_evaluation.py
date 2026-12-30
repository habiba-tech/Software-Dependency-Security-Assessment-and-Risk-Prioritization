from __future__ import annotations

import json
import math

from dep_risk.evaluation import (
    compare_rankings,
    evaluate_rq1,
    evaluate_rq2,
    evaluate_rq3,
    kendall_tau_b,
    spearman_correlation,
)
from dep_risk.finding_models import Finding, SeverityParseDiagnostic, VulnerabilityFinding
from dep_risk.scoring import ScoredFinding, score_primary


def _finding(path: str, *, s_sev: float = 5.0, malicious: bool = False, tier: str | None = None):
    finding = Finding(
        package_path=path,
        package_name="pkg",
        package_version="1.0.0",
        directness="direct",
        environment="production",
        dependency_depth=0,
        optional=False,
        dev_optional=False,
        source_record_index=0,
        alignment={},
        overall_vulnerability_status="affected",
        overall_malicious_status="confirmed_malicious" if malicious else "not_found_in_snapshot",
        has_verified_vulnerability=True,
        has_confirmed_malicious=malicious,
        is_security_finding=True,
        verified_vulnerability_count=1,
        severity_status="parsed",
        s_sev=s_sev,
        severity_pool=[s_sev],
        severity_placeholder_applied=False,
        missing_severity_vuln_ids=[],
        vulnerabilities=[
            VulnerabilityFinding(
                vuln_id=f"GHSA-{path}",
                aliases=[],
                affected_status="affected",
                detail_consistent=True,
                detail_consistent_values=[True],
                assessment_reasons=["test"],
                severity_diagnostic=SeverityParseDiagnostic(status="accepted", method="max_valid_score", score=s_sev),
                severity_score=s_sev,
                severity_status="parsed",
            )
        ],
    )
    return finding


def _scored(path: str, rank: int | None, *, tier: str = "High", score: float = 70.0, malicious: bool = False):
    return ScoredFinding(
        finding=_finding(path, malicious=malicious),
        approach="C",
        score=score,
        pre_cap_score=score,
        s_sev=score / 10.0,
        u_mal=40.0 if malicious else 0.0,
        u_ctx=10.0,
        w_directness=3.0,
        w_scope=2.0,
        w_depth=0.0,
        w_ctx_raw=5.0,
        x_ctx=1.0,
        score_a=score,
        score_b=min(100.0, score + (40.0 if malicious else 0.0)),
        score_b_pre_cap=score + (40.0 if malicious else 0.0),
        score_c=min(100.0, score + 10.0),
        score_c_pre_cap=score + 10.0,
        pre_cap_scores={"A": score, "B": score + 40.0, "C": score + 10.0},
        capped_scores={"A": score, "B": min(100.0, score + 40.0), "C": min(100.0, score + 10.0)},
        saturation=False,
        tier=tier,
        rank=rank,
        explanation="test explanation",
        evidence_status={"is_security_finding": True},
    )


def test_cl4_retention_high_retention_and_rank_shift():
    baseline = [
        _scored("a", 1, tier="Critical"),
        _scored("b", 2, tier="High"),
        _scored("c", 3, tier="High"),
        _scored("d", 4, tier="Medium"),
        _scored("e", 5, tier="Medium"),
        _scored("f", 6, tier="Low"),
    ]
    variant = [
        _scored("b", 1, tier="Critical"),
        _scored("a", 2, tier="High"),
        _scored("c", 3, tier="High"),
        _scored("e", 4, tier="High"),
        _scored("d", 5, tier="Medium"),
        _scored("f", 6, tier="Low"),
    ]
    metrics = compare_rankings(baseline, variant)
    assert metrics["Retention@5"] == 1.0
    assert metrics["HighRetention@5"] == 4 / 5
    assert metrics["RankDisplacements@5"] == {"a": 1, "b": 1, "c": 0, "d": 1, "e": 1}
    assert metrics["MeanRankShift@5"] == 0.8
    assert metrics["MaxRankShift@5"] == 1
    assert metrics["MissingBaselineTop5Count"] == 0
    assert metrics["ExcludedFromComparisonCount"] == 0
    assert metrics["Spearman"] is not None
    assert metrics["KendallTauB"] is not None


def test_u3_missing_baseline_top5_yields_none_rank_shifts_and_counts():
    baseline = [_scored(chr(ord("a") + i), i + 1) for i in range(5)]
    variant = [_scored(chr(ord("a") + i), i + 1) for i in range(4)]
    metrics = compare_rankings(baseline, variant)
    assert metrics["Retention@5"] == 4 / 5
    assert metrics["HighRetention@5"] == 4 / 5
    assert metrics["MissingBaselineTop5Count"] == 1
    assert metrics["RankDisplacements@5"]["e"] is None
    assert metrics["MeanRankShift@5"] is None
    assert metrics["MaxRankShift@5"] is None
    assert metrics["BaselineOnlyCount"] == 1
    assert metrics["VariantOnlyCount"] == 0
    assert metrics["ExcludedFromComparisonCount"] == 1


def test_c8_denominator_when_fewer_than_five_findings():
    baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    variant = [_scored("c", 1), _scored("a", 2)]
    metrics = compare_rankings(baseline, variant)
    assert metrics["baseline_top_k_size"] == 3
    assert metrics["Retention@5"] == 2 / 3
    assert metrics["HighRetention@5"] == 2 / 3
    assert metrics["MeanRankShift@5"] is None
    assert metrics["MaxRankShift@5"] is None
    assert metrics["MissingBaselineTop5Count"] == 1


def test_u2_intersection_only_correlations_and_tau_b():
    baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3), _scored("d", 4)]
    variant = [_scored("a", 1), _scored("c", 2), _scored("b", 3)]
    assert spearman_correlation(baseline, variant) is not None
    assert kendall_tau_b(baseline, variant) is not None
    metrics = compare_rankings(baseline, variant)
    assert metrics["IntersectionCount"] == 3
    assert metrics["ExcludedFromComparisonCount"] == 1
    assert metrics["BaselineOnlyCount"] == 1
    assert spearman_correlation(baseline, [_scored("a", 1)]) is None
    assert kendall_tau_b(baseline, [_scored("a", 1)]) is None


def test_kendall_tau_b_exact_value():
    baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    variant = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    assert math.isclose(kendall_tau_b(baseline, variant), 1.0)
    reversed_variant = [_scored("c", 1), _scored("b", 2), _scored("a", 3)]
    assert math.isclose(kendall_tau_b(baseline, reversed_variant), -1.0)


def test_spearman_exact_value_on_complete_ranks():
    baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    variant = [_scored("a", 1), _scored("c", 2), _scored("b", 3)]
    assert math.isclose(spearman_correlation(baseline, variant), 0.5)


def test_correlations_one_missing_rank_excludes_pair_only():
    baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3), _scored("d", 4)]
    variant = [_scored("a", 1), _scored("c", 2), _scored("b", 3), _scored("d", None)]
    ranked_baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    ranked_variant = [_scored("a", 1), _scored("c", 2), _scored("b", 3)]
    assert math.isclose(spearman_correlation(baseline, variant), spearman_correlation(ranked_baseline, ranked_variant))
    assert math.isclose(kendall_tau_b(baseline, variant), kendall_tau_b(ranked_baseline, ranked_variant))
    metrics = compare_rankings(baseline, variant)
    assert metrics["RankDisplacements@5"]["d"] is None
    assert metrics["MeanRankShift@5"] is None
    assert metrics["MaxRankShift@5"] is None
    assert metrics["MissingBaselineTop5Count"] == 1


def test_correlations_multiple_missing_ranks_and_none_below_two_pairs():
    baseline = [
        _scored("a", 1), _scored("b", 2), _scored("c", 3),
        _scored("d", None), _scored("e", None),
    ]
    variant = [
        _scored("a", 2), _scored("b", 1), _scored("c", 3),
        _scored("d", None), _scored("e", None),
    ]
    ranked_baseline = [_scored("a", 1), _scored("b", 2), _scored("c", 3)]
    ranked_variant = [_scored("a", 2), _scored("b", 1), _scored("c", 3)]
    assert math.isclose(spearman_correlation(baseline, variant), spearman_correlation(ranked_baseline, ranked_variant))
    assert math.isclose(kendall_tau_b(baseline, variant), kendall_tau_b(ranked_baseline, ranked_variant))
    one_base = [_scored("a", 1), _scored("b", None)]
    one_var = [_scored("a", 1), _scored("b", None)]
    assert spearman_correlation(one_base, one_var) is None
    assert kendall_tau_b(one_base, one_var) is None


def test_correlations_empty_and_incomplete_rank_inputs():
    assert spearman_correlation([], []) is None
    assert kendall_tau_b([], []) is None
    baseline = [_scored("a", 1), _scored("b", 2)]
    assert spearman_correlation(baseline, []) is None
    assert kendall_tau_b(baseline, []) is None
    incomplete_variant = [_scored("a", None), _scored("b", 2)]
    assert spearman_correlation(baseline, incomplete_variant) is None
    assert kendall_tau_b(baseline, incomplete_variant) is None
    assert compare_rankings([], [])["Spearman"] is None


def test_evaluate_rq1_unknown_labels_reported_separately():
    rows = [
        {"predicted": True, "actual": True},
        {"predicted": True, "actual": False},
        {"predicted": False, "actual": True},
        {"predicted": False, "actual": False},
        {"predicted": True, "actual": None},
        {"predicted": False, "actual": None},
    ]
    metrics = evaluate_rq1(rows)
    assert metrics["unknown_count"] == 2
    assert metrics["known_label_count"] == 4
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["f1_score"] == 0.5
    assert metrics["false_positive_rate"] == 0.5


def test_evaluate_rq2_pairwise_same_findings():
    findings = [_finding("a", s_sev=5.0), _finding("b", s_sev=7.0, malicious=True), _finding("c", s_sev=2.0)]
    scoring = score_primary(findings)
    rq2 = evaluate_rq2(scoring)
    assert rq2["same_findings_across_approaches"] is True
    assert rq2["common_finding_count"] == 3
    assert set(rq2["comparisons"]) == {"A_vs_B", "A_vs_C", "B_vs_C"}
    for comparison in rq2["comparisons"].values():
        assert comparison["ExcludedFromComparisonCount"] == 0


def test_evaluate_rq3_explanation_evidence_remediation_and_rubric():
    findings = [
        _finding("a", s_sev=8.0),
        _finding("b", s_sev=6.0, malicious=True),
        _finding("c", s_sev=None, malicious=True),
    ]
    for finding in findings:
        finding.has_verified_vulnerability = finding.s_sev is not None
        finding.is_security_finding = True
    scored = score_primary(findings).approaches["C"]
    limited = evaluate_rq3(scored)
    assert limited["explanation_completeness"] == 1.0
    assert limited["evidence_breakdown"]["verified_vulnerability_only"] == 1
    assert limited["evidence_breakdown"]["confirmed_malicious_only"] == 1
    assert limited["precision_at_k"]["Precision@5"] is None
    assert limited["remediation_coverage"] is None
    assert len(limited["limitations"]) == 2

    full = evaluate_rq3(
        scored,
        rubric={"a": True, "b": False, "c": False},
        remediation_records={
            "a": {"fixed_version_verified": True},
            "b": {"fixed_version_verified": False},
            "c": {"fixed_version_verified": True},
        },
    )
    assert full["remediation_coverage"] == 2 / 3
    assert full["precision_at_k"]["Precision@5"] is not None
    assert json.dumps(full, sort_keys=True)
