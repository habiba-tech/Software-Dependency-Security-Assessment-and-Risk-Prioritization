from __future__ import annotations

import json

from dep_risk.finding_models import Finding, SeverityParseDiagnostic, VulnerabilityFinding
from dep_risk.scoring import (
    APPROACHES,
    ScoreParameters,
    compute_score_components,
    risk_tier,
    score_and_rank,
    score_finding,
    score_primary,
)


def _finding(
    path: str,
    *,
    name: str = "pkg",
    version: str = "1.0.0",
    directness: str = "direct",
    environment: str = "production",
    depth: int | None = 0,
    s_sev: float | None = 7.5,
    malicious: bool = False,
    vuln_count: int = 1,
    verified: bool | None = None,
):
    has_verified = (s_sev is not None) if verified is None else verified
    vulnerabilities = [
        VulnerabilityFinding(
            vuln_id=f"GHSA-{path}-{i}",
            aliases=[],
            affected_status="affected",
            detail_consistent=True,
            detail_consistent_values=[True],
            assessment_reasons=["test"],
            severity_diagnostic=SeverityParseDiagnostic(
                status="accepted",
                selected_index=0,
                method="max_valid_score",
                score=s_sev if has_verified else None,
            ),
            severity_score=s_sev if has_verified else None,
            severity_status="parsed" if has_verified and s_sev is not None else "missing",
        )
        for i in range(vuln_count)
    ]
    return Finding(
        package_path=path,
        package_name=name,
        package_version=version,
        directness=directness,
        environment=environment,
        dependency_depth=depth,
        optional=False,
        dev_optional=False,
        source_record_index=0,
        alignment={},
        overall_vulnerability_status="affected" if has_verified else "no_known_vulnerabilities",
        overall_malicious_status="confirmed_malicious" if malicious else "not_found_in_snapshot",
        has_verified_vulnerability=has_verified,
        has_confirmed_malicious=malicious,
        is_security_finding=has_verified or malicious,
        verified_vulnerability_count=vuln_count if has_verified else 0,
        severity_status="parsed" if has_verified and s_sev is not None else "no_verified_vulnerability",
        s_sev=s_sev if has_verified else (0.0 if malicious else None),
        severity_pool=[s_sev] * vuln_count if has_verified and s_sev is not None else [],
        severity_placeholder_applied=False,
        missing_severity_vuln_ids=[],
        vulnerabilities=vulnerabilities,
    )


def test_formulas_and_component_preservation():
    finding = _finding("node_modules/a", s_sev=7.5, malicious=True)
    comp = compute_score_components(finding)
    assert comp["w_directness"] == 3.0
    assert comp["w_scope"] == 2.0
    assert comp["w_ctx_raw"] == 5.0
    assert comp["x_ctx"] == 1.0
    assert comp["u_ctx"] == 10.0
    assert comp["u_mal"] == 40.0
    assert comp["score_a"] == 75.0
    assert comp["score_b"] == 100.0
    assert comp["score_b_pre_cap"] == 115.0
    assert comp["score_c_pre_cap"] == 110.0
    scored = score_finding(finding, "C")
    assert scored.score == 100.0
    assert scored.pre_cap_score == 110.0
    assert scored.saturation is True
    assert scored.evidence_status["is_security_finding"] is True
    assert "saturated_at_100" in scored.explanation
    dumped = json.dumps(scored.to_dict(), sort_keys=True)
    assert "pre_cap_scores" in dumped and "evidence_status" in dumped


def test_context_weights_and_unknown_values():
    assert compute_score_components(_finding("a", s_sev=4.0, directness="transitive", environment="development"))["u_ctx"] == 3.0
    assert compute_score_components(_finding("a", s_sev=4.0, directness="unknown", environment="unknown"))["u_ctx"] == 5.0
    assert compute_score_components(_finding("a", s_sev=4.0, directness="direct", environment="optional"))["u_ctx"] == 7.0


def test_separate_a_b_c_rankings_over_same_eligible_set():
    findings = [
        _finding("node_modules/a", s_sev=5.0, malicious=False),
        _finding("node_modules/b", s_sev=None, malicious=True, verified=False),
        _finding("node_modules/c", s_sev=9.0, malicious=False),
        _finding("node_modules/not-finding", s_sev=None, malicious=False, verified=False),
    ]
    result = score_primary(findings)
    assert result.counts["eligible_security_findings"] == 3
    assert result.counts["ineligible_findings"] == 1
    assert set(result.approaches) == set(APPROACHES)
    for approach in APPROACHES:
        assert len(result.approaches[approach]) == 3
        assert [item.rank for item in result.approaches[approach]] == [1, 2, 3]
    assert [item.package_path for item in result.approaches["A"]] == [
        "node_modules/c", "node_modules/a", "node_modules/b"
    ]
    malicious_only = next(i for i in result.approaches["A"] if i.package_path == "node_modules/b")
    assert malicious_only.score == 0.0
    assert malicious_only.tier == "None"
    assert malicious_only.u_mal == 40.0
    assert [i.package_path for i in result.approaches["B"]] == [
        "node_modules/c", "node_modules/a", "node_modules/b"
    ]
    assert [i.package_path for i in result.approaches["C"]] == [
        "node_modules/c", "node_modules/a", "node_modules/b"
    ]


def test_risk_tier_boundaries():
    assert risk_tier(80.0) == "Critical"
    assert risk_tier(79.999999) == "High"
    assert risk_tier(60.0) == "High"
    assert risk_tier(59.999999) == "Medium"
    assert risk_tier(35.0) == "Medium"
    assert risk_tier(34.999999) == "Low"
    assert risk_tier(1.0) == "Low"
    assert risk_tier(0.0) == "None"


def test_formula_boundaries_with_context_zero():
    params = ScoreParameters(context_uplift_max=0.0)
    for sev, expected in ((8.0, "Critical"), (6.0, "High"), (3.5, "Medium"), (0.1, "Low"), (0.0, "None")):
        scored = score_finding(_finding("a", s_sev=sev), "A", params=params)
        assert scored.tier == expected
        assert scored.score == sev * 10.0


def test_tie_breaker_1_higher_malicious_uplift():
    high = _finding("node_modules/z", s_sev=2.0, malicious=True)
    low = _finding("node_modules/a", s_sev=6.0, malicious=False)
    assert score_finding(high, "B").score == score_finding(low, "B").score == 60.0
    ranked = score_and_rank([low, high], approach="B")
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]


def test_tie_breaker_2_higher_severity():
    ranked = score_and_rank(
        [_finding("node_modules/a", s_sev=4.0), _finding("node_modules/z", s_sev=8.0)],
        approach="A",
    )
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]


def test_tie_breaker_3_higher_u_ctx_before_lower_priority_ties():
    params = ScoreParameters(depth_enabled=True)
    deeper = _finding("node_modules/z", s_sev=7.0, malicious=True, depth=1)
    shallower = _finding("node_modules/a", s_sev=7.0, malicious=True, depth=None)
    assert score_finding(deeper, "C", params=params).score == 100.0
    assert score_finding(shallower, "C", params=params).score == 100.0
    ranked = score_and_rank([shallower, deeper], approach="C", params=params)
    assert ranked[0].u_ctx > ranked[1].u_ctx
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]


def test_tie_breaker_4_directness_when_u_ctx_equal():
    direct_dev = _finding("node_modules/z", s_sev=5.0, directness="direct", environment="development")
    unknown_prod = _finding("node_modules/a", s_sev=5.0, directness="unknown", environment="production")
    assert compute_score_components(direct_dev)["u_ctx"] == compute_score_components(unknown_prod)["u_ctx"]
    ranked = score_and_rank([unknown_prod, direct_dev], approach="C")
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]

    unknown_opt = _finding("node_modules/z", s_sev=5.0, directness="unknown", environment="optional")
    transitive_unknown = _finding("node_modules/a", s_sev=5.0, directness="transitive", environment="unknown")
    assert compute_score_components(unknown_opt)["u_ctx"] == compute_score_components(transitive_unknown)["u_ctx"]
    ranked = score_and_rank([transitive_unknown, unknown_opt], approach="C")
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]


def test_tie_breaker_5_environment_when_u_ctx_equal():
    optional = _finding("node_modules/z", s_sev=5.0, directness="direct", environment="optional")
    development = _finding("node_modules/a", s_sev=5.0, directness="direct", environment="development")
    assert compute_score_components(optional)["u_ctx"] == compute_score_components(development)["u_ctx"]
    ranked = score_and_rank([development, optional], approach="C")
    assert [i.package_path for i in ranked] == ["node_modules/z", "node_modules/a"]


def test_tie_breakers_6_to_9():
    more_vulns = _finding("node_modules/z", s_sev=5.0, vuln_count=2)
    fewer_vulns = _finding("node_modules/a", s_sev=5.0, vuln_count=1)
    assert [i.package_path for i in score_and_rank([fewer_vulns, more_vulns])] == [
        "node_modules/z", "node_modules/a"
    ]

    name_b = _finding("node_modules/b", name="alpha", version="1.0.0")
    name_a = _finding("node_modules/a", name="beta", version="1.0.0")
    assert [i.package_path for i in score_and_rank([name_b, name_a])] == ["node_modules/b", "node_modules/a"]

    ver_old = _finding("node_modules/z", name="pkg", version="1.0.0")
    ver_new = _finding("node_modules/a", name="pkg", version="2.0.0")
    assert [i.package_path for i in score_and_rank([ver_old, ver_new])] == ["node_modules/z", "node_modules/a"]

    path_a = _finding("node_modules/aaa", name="pkg", version="1.0.0")
    path_b = _finding("node_modules/bbb", name="pkg", version="1.0.0")
    assert [i.package_path for i in score_and_rank([path_b, path_a])] == ["node_modules/aaa", "node_modules/bbb"]


def test_deterministic_ranking_for_identical_inputs_in_different_order():
    findings = [
        _finding("node_modules/a", s_sev=5.0, directness="transitive", environment="development"),
        _finding("node_modules/b", s_sev=5.0, directness="direct", environment="production"),
        _finding("node_modules/c", s_sev=9.0, malicious=True),
        _finding("node_modules/d", s_sev=None, malicious=True, verified=False),
    ]
    baseline = score_primary(findings).to_dict()
    reversed_result = score_primary(list(reversed(findings))).to_dict()
    assert json.dumps(baseline, sort_keys=True) == json.dumps(reversed_result, sort_keys=True)
