from __future__ import annotations

import json

from dep_risk.finding_models import Finding, SeverityParseDiagnostic, VulnerabilityFinding
from dep_risk.scoring import ScoreParameters, compute_score_components, score_finding, score_primary
from dep_risk.sensitivity import (
    SA10_CONTEXT_UPLIFT_VALUES,
    SA9_MAL_UPLIFT_VALUES,
    run_sensitivity_analysis,
)


def _finding(
    path: str,
    *,
    severities: list[float | None],
    malicious: bool = False,
    directness: str = "direct",
    environment: str = "production",
    depth: int | None = 0,
):
    verified = bool(severities)
    vulnerabilities = [
        VulnerabilityFinding(
            vuln_id=f"GHSA-{path}-{i}",
            aliases=[],
            affected_status="affected",
            detail_consistent=True,
            detail_consistent_values=[True],
            assessment_reasons=["test"],
            severity_diagnostic=SeverityParseDiagnostic(
                status="accepted" if score is not None else "no_valid_severity",
                selected_index=0 if score is not None else None,
                method="max_valid_score" if score is not None else None,
                score=score,
            ),
            severity_score=score,
            severity_status="parsed" if score is not None else "missing",
        )
        for i, score in enumerate(severities)
    ]
    placeholder_applied = any(score is None for score in severities)
    pool = [2.0 if score is None else score for score in severities]
    s_sev = max(pool) if pool else (0.0 if malicious else None)
    return Finding(
        package_path=path,
        package_name="pkg",
        package_version="1.0.0",
        directness=directness,
        environment=environment,
        dependency_depth=depth,
        optional=False,
        dev_optional=False,
        source_record_index=0,
        alignment={},
        overall_vulnerability_status="affected" if verified else "no_known_vulnerabilities",
        overall_malicious_status="confirmed_malicious" if malicious else "not_found_in_snapshot",
        has_verified_vulnerability=verified,
        has_confirmed_malicious=malicious,
        is_security_finding=verified or malicious,
        verified_vulnerability_count=len(severities),
        severity_status=(
            "missing_severity_placeholder" if verified and not any(s is not None for s in severities)
            else ("parsed" if verified else "no_verified_vulnerability")
        ),
        s_sev=s_sev,
        severity_pool=pool,
        severity_placeholder_applied=placeholder_applied,
        missing_severity_vuln_ids=[f"GHSA-{path}-{i}" for i, s in enumerate(severities) if s is None],
        vulnerabilities=vulnerabilities,
    )


def _sample_findings():
    return [
        _finding("node_modules/a", severities=[8.0, 4.0], depth=1),
        _finding("node_modules/b", severities=[6.0, 2.0], directness="transitive", environment="development"),
        _finding("node_modules/c", severities=[], malicious=True),
        _finding("node_modules/d", severities=[None], malicious=True, environment="optional", depth=None),
        _finding("node_modules/e", severities=[9.0, 7.0, 5.0, 3.0], environment="unknown"),
        _finding("node_modules/f", severities=[7.0], directness="transitive", malicious=True, depth=None),
    ]


def _by_path(variant):
    return {item.package_path: item for item in variant.ranking}


def test_all_ten_analyses_and_sweep_values_present_and_deterministic():
    findings = _sample_findings()
    baseline = score_primary(findings)
    before = json.dumps(baseline.to_dict(), sort_keys=True)
    findings_before = json.dumps([f.to_dict() for f in findings], sort_keys=True)

    result = run_sensitivity_analysis(findings, baseline_scoring=baseline)

    assert result.status == "completed"
    assert result.baseline_approach == "C"
    assert [v.analysis for v in result.variants] == [f"SA{i}" for i in range(1, 9)] + [
        "SA9", "SA9", "SA9", "SA9", "SA10", "SA10", "SA10"
    ]
    assert [v.variant_id for v in result.variants] == [
        "SA1", "SA2", "SA3", "SA4", "SA5", "SA6", "SA7", "SA8",
        "SA9_MAL_25", "SA9_MAL_30", "SA9_MAL_40", "SA9_MAL_50",
        "SA10_CONTEXT_5", "SA10_CONTEXT_10", "SA10_CONTEXT_15",
    ]
    assert json.dumps(baseline.to_dict(), sort_keys=True) == before
    assert json.dumps([f.to_dict() for f in findings], sort_keys=True) == findings_before
    reordered = run_sensitivity_analysis(list(reversed(findings)), baseline_scoring=baseline)
    assert json.dumps(result.to_dict(), sort_keys=True) == json.dumps(reordered.to_dict(), sort_keys=True)


def test_sa1_mean_severity_with_placeholder():
    variant = _by_path(run_sensitivity_analysis(_sample_findings()).variants[0])
    assert variant["node_modules/a"].s_sev == 6.0
    assert variant["node_modules/a"].score == 70.0
    assert variant["node_modules/b"].s_sev == 4.0
    assert variant["node_modules/d"].s_sev == 2.0
    assert variant["node_modules/e"].s_sev == 6.0
    assert variant["node_modules/e"].score == 68.0
    assert variant["node_modules/c"].s_sev == 0.0


def test_sa2_malicious_uplift_zero_only():
    variant = _by_path(run_sensitivity_analysis(_sample_findings()).variants[1])
    assert variant["node_modules/c"].u_mal == 0.0
    assert variant["node_modules/c"].score == 10.0
    assert variant["node_modules/a"].score == 90.0
    assert variant["node_modules/d"].score == 27.0


def test_sa3_context_uplift_zero_only():
    variant = _by_path(run_sensitivity_analysis(_sample_findings()).variants[2])
    assert variant["node_modules/a"].u_ctx == 0.0
    assert variant["node_modules/a"].score == 80.0
    assert variant["node_modules/c"].score == 40.0


def test_sa4_depth_formula_and_only_c_affected():
    findings = _sample_findings()
    variant = _by_path(run_sensitivity_analysis(findings).variants[3])
    assert variant["node_modules/a"].u_ctx == 15.0
    assert variant["node_modules/a"].score == 95.0
    assert variant["node_modules/d"].u_ctx == 8.75
    assert variant["node_modules/d"].score == 68.75

    depth_params = ScoreParameters(depth_enabled=True)
    a = findings[0]
    assert compute_score_components(a, params=depth_params)["score_b"] == compute_score_components(a)["score_b"]
    assert score_finding(a, "B", params=depth_params).score == score_finding(a, "B").score
    assert run_sensitivity_analysis(findings).variants[3].parameters["depth_enabled"] is True


def test_sa5_excludes_verified_missing_severity_even_when_malicious():
    result = run_sensitivity_analysis(_sample_findings())
    variant = result.variants[4]
    paths = {item.package_path for item in variant.ranking}
    assert "node_modules/d" not in paths
    assert "node_modules/c" in paths
    assert variant.counts["sa5_excluded_count"] == 1
    assert variant.counts["ranked_findings"] == 5
    excluded = variant.unranked_or_excluded[0]
    assert excluded.package_path == "node_modules/d"
    assert excluded.status == "excluded_sa5_missing_verified_severity"
    assert excluded.severity_aggregate == 2.0
    assert "not safe or negative" in excluded.reason


def test_sa6_top_three_mean_and_u1_unranked_missing_severity():
    variant = run_sensitivity_analysis(_sample_findings()).variants[5]
    ranked = _by_path(variant)
    assert ranked["node_modules/a"].s_sev == 6.0
    assert ranked["node_modules/b"].s_sev == 4.0
    assert ranked["node_modules/e"].s_sev == 7.0
    assert ranked["node_modules/e"].score == 78.0
    assert ranked["node_modules/f"].s_sev == 7.0
    unranked = {item.package_path: item for item in variant.unranked_or_excluded}
    assert set(unranked) == {"node_modules/c", "node_modules/d"}
    for item in unranked.values():
        assert item.status == "unranked_missing_severity"
        assert item.severity_aggregate is None
        assert item.score is None
    assert variant.counts["sa6_missing_severity_count"] == 2
    assert variant.counts["sa6_unranked_count"] == 2
    assert variant.counts["ranked_findings"] == 4


def test_sa7_directness_weights_equal_with_normalization_unchanged():
    result = run_sensitivity_analysis(_sample_findings())
    variant = result.variants[6]
    by_path = _by_path(variant)
    assert by_path["node_modules/a"].w_directness == 1.0
    assert by_path["node_modules/a"].u_ctx == 6.0
    assert by_path["node_modules/a"].score == 86.0
    assert by_path["node_modules/b"].w_directness == 1.0
    assert by_path["node_modules/b"].u_ctx == 3.0
    assert variant.parameters["context_normalizer"] == 5.0


def test_sa8_environment_weights_equal_with_normalization_unchanged():
    result = run_sensitivity_analysis(_sample_findings())
    variant = result.variants[7]
    by_path = _by_path(variant)
    assert by_path["node_modules/a"].w_scope == 1.0
    assert by_path["node_modules/a"].u_ctx == 8.0
    assert by_path["node_modules/a"].score == 88.0
    assert by_path["node_modules/b"].w_scope == 1.0
    assert by_path["node_modules/b"].u_ctx == 4.0
    assert variant.parameters["context_normalizer"] == 5.0


def test_sa9_sweep_values_with_context_fixed():
    variants = [v for v in run_sensitivity_analysis(_sample_findings()).variants if v.analysis == "SA9"]
    assert len(variants) == len(SA9_MAL_UPLIFT_VALUES)
    for variant, expected_value in zip(variants, SA9_MAL_UPLIFT_VALUES):
        assert variant.parameters["mal_uplift"] == float(expected_value)
        assert variant.parameters["context_uplift_max"] == 10.0
        by_path = _by_path(variant)
        assert by_path["node_modules/c"].u_mal == float(expected_value)
        assert by_path["node_modules/c"].score == float(expected_value) + 10.0


def test_sa10_sweep_values_with_malicious_fixed():
    variants = [v for v in run_sensitivity_analysis(_sample_findings()).variants if v.analysis == "SA10"]
    assert len(variants) == len(SA10_CONTEXT_UPLIFT_VALUES)
    for variant, expected_value in zip(variants, SA10_CONTEXT_UPLIFT_VALUES):
        assert variant.parameters["context_uplift_max"] == float(expected_value)
        assert variant.parameters["mal_uplift"] == 40.0
        by_path = _by_path(variant)
        assert by_path["node_modules/a"].u_ctx == float(expected_value)
        assert by_path["node_modules/a"].score == 80.0 + float(expected_value)
