from __future__ import annotations

from copy import deepcopy
import json

import pytest

from dep_risk.finding_builder import FindingAlignmentError, build_findings
from dep_risk.finding_models import FindingBuilderResult
from dep_risk.openssf_enrichment import (
    DependencyMaliciousResult,
    OpenSSFMaliciousEnrichmentResult,
)
from dep_risk.osv_enrichment import DependencyOSVResult, OSVEnrichmentResult
from dep_risk.osv_models import AffectedVersionAssessment, VulnerabilityEvidence
from dep_risk.dependency_parser import DependencyParseResult, DependencyRecord


def _dep_record(path: str, name: str = "pkg", version: str = "1.0.0"):
    return DependencyRecord(
        package_name=name,
        package_version=version,
        package_path=path,
        directness="direct",
        environment="production",
        dependency_depth=0,
        optional=False,
        dev_optional=False,
        is_local_link=False,
        link_target=None,
        is_peer=False,
        is_installed=True,
        security_match_eligible=True,
        manifest_declared=True,
        name_resolution_source="lockfile_path",
        record_status="valid",
    )


def _vuln_evidence(vuln_id: str, severity: list[dict], aliases: list[str] | None = None):
    return VulnerabilityEvidence(
        vuln_id=vuln_id,
        aliases=list(aliases or []),
        severity=deepcopy(severity),
    )


def _assessment(vuln_id: str, detail_consistent: bool | None = True, reason: str = "osv_reported_match_for_supplied_version"):
    return AffectedVersionAssessment(
        vuln_id=vuln_id,
        affected_status="affected",
        reason=reason,
        detail_consistent=detail_consistent,
    )


def _make_inputs(specs: list[dict]):
    s2_records = []
    s3_results = []
    s4_results = []
    for spec in specs:
        record = _dep_record(
            spec["path"],
            spec.get("name", "pkg"),
            spec.get("version", "1.0.0"),
        )
        if "directness" in spec:
            record.directness = spec["directness"]
        if "environment" in spec:
            record.environment = spec["environment"]
        if "depth" in spec:
            record.dependency_depth = spec["depth"]
        s2_data = record.to_dict()
        s2_records.append(record)

        ev_raw = spec.get("evidence", [])
        assessments = [
            _assessment(v["vuln_id"], v.get("detail_consistent", True))
            for v in ev_raw
        ]
        s3_results.append(
            DependencyOSVResult(
                package_path=spec["path"],
                package_name=s2_data["package_name"],
                package_version=s2_data["package_version"],
                security_match_eligible=True,
                check_status="checked",
                query_status="success",
                not_checked_reason=None,
                pagination_complete=True,
                vulnerabilities=[_vuln_evidence(v["vuln_id"], v["severity"], v.get("aliases")) for v in ev_raw],
                affected_assessments=assessments,
                overall_vulnerability_status=spec.get("osv_status", "affected" if ev_raw else "no_known_vulnerabilities"),
                source_record=deepcopy(s2_data),
            )
        )
        s4_results.append(
            DependencyMaliciousResult(
                package_path=spec["path"],
                package_name=s2_data["package_name"],
                package_version=s2_data["package_version"],
                security_match_eligible=True,
                check_status="checked",
                overall_malicious_status=spec.get("malicious_status", "not_found_in_snapshot"),
                not_checked_reason=None,
                match_reason="test",
                source_record=deepcopy(s2_data),
            )
        )

    parse_result = DependencyParseResult(
        status="parsed",
        project_path="proj",
        manifest_path="proj/package.json",
        lockfile_path="proj/package-lock.json",
        lockfile_version=3,
        records=s2_records,
    )
    osv_result = OSVEnrichmentResult(
        status="completed",
        assessment_timestamp="2026-12-27T00:00:00Z",
        osv_api_base_url="https://api.osv.dev",
        dependency_results=s3_results,
    )
    openssf_result = OpenSSFMaliciousEnrichmentResult(
        status="completed",
        assessment_timestamp="2026-12-27T00:00:00Z",
        dependency_results=s4_results,
    )
    return parse_result, osv_result, openssf_result


def test_preserves_s2_order_and_alignment_identity():
    specs = [
        {"path": "node_modules/z", "name": "z", "version": "2.0.0", "evidence": [{"vuln_id": "GHSA-z", "severity": [{"type": "CVSS_V3", "score": 7.5}]}]},
        {"path": "node_modules/a", "name": "a", "version": "1.0.0"},
        {"path": "node_modules/m", "name": "m", "version": "3.0.0", "malicious_status": "confirmed_malicious"},
    ]
    result = build_findings(*_make_inputs(specs))
    assert isinstance(result, FindingBuilderResult)
    assert [f.package_path for f in result.findings] == [s["path"] for s in specs]
    assert result.alignment["alignment_key"] == "package_path"
    assert all(len(f.alignment["identity_checks"]) == 2 for f in result.findings)
    assert result.counts["security_findings"] == 2
    assert result.counts["non_security_dependencies"] == 1
    assert result.counts["malicious_only_findings"] == 1
    dumped = json.dumps(result.to_dict(), sort_keys=True)
    assert dumped == json.dumps(build_findings(*_make_inputs(specs)).to_dict(), sort_keys=True)


def test_cl2_max_valid_severity_and_deduplication_by_source_vuln_id_only():
    specs = [
        {
            "path": "node_modules/pkg",
            "evidence": [
                {
                    "vuln_id": "GHSA-1",
                    "aliases": ["CVE-2026-0001"],
                    "severity": [
                        {"type": "CVSS_V3", "score": 4.0},
                        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
                        {"type": "CVSS_V3", "score": "not-a-vector"},
                    ],
                },
                {
                    "vuln_id": "GHSA-1",
                    "aliases": ["CVE-2026-0001", "CVE-2026-0002"],
                    "severity": [{"type": "CVSS_V3", "score": 9.8}],
                },
                {"vuln_id": "GHSA-2", "severity": [{"type": "CVSS_V3", "score": 6.4}]},
            ],
        }
    ]
    result = build_findings(*_make_inputs(specs))
    finding = result.security_findings[0]
    assert len(finding.vulnerabilities) == 2
    assert finding.verified_vulnerability_count == 2
    first = finding.vulnerabilities[0]
    assert first.vuln_id == "GHSA-1"
    assert first.aliases == ["CVE-2026-0001", "CVE-2026-0002"]
    assert first.severity_score == 9.8
    assert first.severity_diagnostic.method == "max_valid_score"
    assert first.severity_diagnostic.selected_index == 3
    assert len(first.raw_evidence) == 2
    assert first.evidence_indexes == [0, 1]
    assert finding.s_sev == 9.8
    assert finding.severity_pool == [9.8, 6.4]


def test_cl5_verified_affected_with_inconsistent_or_unavailable_detail():
    specs = [
        {
            "path": "node_modules/detail-false",
            "evidence": [{"vuln_id": "GHSA-F", "detail_consistent": False, "severity": [{"type": "CVSS_V3", "score": 8.1}]}],
        },
        {
            "path": "node_modules/detail-none",
            "evidence": [{"vuln_id": "GHSA-N", "detail_consistent": None, "severity": [{"type": "CVSS_V3", "score": 5.5}]}],
        },
    ]
    result = build_findings(*_make_inputs(specs))
    for finding in result.security_findings:
        assert finding.has_verified_vulnerability is True
        assert finding.verified_vulnerability_count == 1
        assert finding.s_sev is not None
    codes = [w["code"] for w in result.findings[0].warnings]
    assert "S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT" in codes
    codes = [w["code"] for w in result.findings[1].warnings]
    assert "S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE" in codes


def test_missing_severity_uses_placeholder_and_preserves_original_status():
    specs = [
        {
            "path": "node_modules/missing",
            "evidence": [
                {"vuln_id": "GHSA-M", "severity": [{"type": "CVSS_V2", "score": 7.5}]},
                {"vuln_id": "GHSA-P", "severity": [{"type": "CVSS_V3", "score": 4.3}]},
            ],
        }
    ]
    finding = build_findings(*_make_inputs(specs)).security_findings[0]
    assert finding.missing_severity_vuln_ids == ["GHSA-M"]
    assert finding.severity_placeholder_applied is True
    assert finding.severity_pool == [2.0, 4.3]
    assert finding.s_sev == 4.3
    assert finding.vulnerabilities[0].severity_score is None
    assert finding.vulnerabilities[0].severity_status == "missing"
    assert finding.vulnerabilities[0].severity_diagnostic.status == "no_valid_severity"
    assert "original_missing_severity_status_preserved" in finding.explanation


def test_all_verified_vulnerabilities_missing_severity_get_2_0_placeholder():
    specs = [{"path": "node_modules/all-missing", "evidence": [{"vuln_id": "GHSA-M", "severity": []}]}]
    finding = build_findings(*_make_inputs(specs)).security_findings[0]
    assert finding.severity_status == "missing_severity_placeholder"
    assert finding.severity_pool == [2.0]
    assert finding.s_sev == 2.0
    assert finding.has_any_parsed_severity is False


def test_all_parsed_severity_status_is_parsed():
    specs = [{"path": "node_modules/parsed", "evidence": [{"vuln_id": "GHSA-P", "severity": [{"type": "CVSS_V3", "score": 7.5}]}]}]
    finding = build_findings(*_make_inputs(specs)).security_findings[0]
    assert finding.severity_status == "parsed"
    assert finding.severity_placeholder_applied is False
    assert finding.has_any_parsed_severity is True


def test_mixed_parsed_and_missing_severity_status_is_not_parsed():
    specs = [
        {
            "path": "node_modules/mixed-severity",
            "evidence": [
                {"vuln_id": "GHSA-M", "severity": [{"type": "CVSS_V2", "score": 7.5}]},
                {"vuln_id": "GHSA-P", "severity": [{"type": "CVSS_V3", "score": 7.5}]},
            ],
        }
    ]
    finding = build_findings(*_make_inputs(specs)).security_findings[0]
    assert finding.severity_status == "mixed_parsed_and_missing_severity"
    assert finding.has_any_parsed_severity is True
    assert finding.severity_placeholder_applied is True
    assert finding.missing_severity_vuln_ids == ["GHSA-M"]
    assert finding.severity_pool == [2.0, 7.5]
    assert finding.s_sev == 7.5
    assert "severity_unknown_placeholder_applied_to=GHSA-M" in finding.explanation


def test_malicious_only_and_mixed_findings():
    specs = [
        {"path": "node_modules/mal-only", "malicious_status": "confirmed_malicious"},
        {
            "path": "node_modules/mixed",
            "evidence": [{"vuln_id": "GHSA-X", "severity": [{"type": "CVSS_V3", "score": 7.2}]}],
            "malicious_status": "confirmed_malicious",
        },
    ]
    findings = build_findings(*_make_inputs(specs)).security_findings
    assert len(findings) == 2
    assert findings[0].has_confirmed_malicious is True
    assert findings[0].has_verified_vulnerability is False
    assert findings[0].is_security_finding is True
    assert findings[0].s_sev == 0.0
    assert findings[0].severity_status == "no_verified_vulnerability"
    assert findings[1].has_confirmed_malicious is True
    assert findings[1].has_verified_vulnerability is True
    assert findings[1].s_sev == 7.2


@pytest.mark.parametrize("status", ["unknown", "not_found_in_snapshot", "not_checked", "error"])
def test_context_alone_and_unknown_malicious_status_never_create_finding(status):
    specs = [{"path": "node_modules/ok", "malicious_status": status}]
    finding = build_findings(*_make_inputs(specs)).findings[0]
    assert finding.is_security_finding is False
    assert finding.s_sev is None
    assert finding.has_confirmed_malicious is False


def test_alignment_fail_closed_on_missing_path():
    parse_result, osv_result, openssf_result = _make_inputs(
        [{"path": "node_modules/a"}, {"path": "node_modules/b"}]
    )
    osv_result.dependency_results = osv_result.dependency_results[:1]
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_MISSING_ALIGNMENT"
    assert "node_modules/b" in exc.value.details["missing_paths"]


def test_alignment_fail_closed_on_duplicate_path():
    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    osv_result.dependency_results.append(deepcopy(osv_result.dependency_results[0]))
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_AMBIGUOUS_ALIGNMENT"


def test_alignment_fail_closed_on_name_version_and_source_identity_conflict():
    for field, value in (("package_name", "other"), ("package_version", "9.9.9")):
        parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
        setattr(osv_result.dependency_results[0], field, value)
        with pytest.raises(FindingAlignmentError) as exc:
            build_findings(parse_result, osv_result, openssf_result)
        assert exc.value.code == "S5_CONFLICTING_ALIGNMENT"
        assert exc.value.details["field"] == field

    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    openssf_result.dependency_results[0].source_record["directness"] = "transitive"
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_CONFLICTING_ALIGNMENT"

    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    osv_result.dependency_results[0].source_record = {}
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_MISSING_ALIGNMENT"


def test_alignment_fail_closed_on_unmatched_vulnerability_evidence():
    parse_result, osv_result, openssf_result = _make_inputs(
        [{"path": "node_modules/a", "evidence": [{"vuln_id": "GHSA-1", "severity": [{"type": "CVSS_V3", "score": 5.0}]}]}]
    )
    osv_result.dependency_results[0].affected_assessments = []
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_MISSING_ALIGNMENT"


def test_alignment_fail_closed_on_status_conflict():
    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    osv_result.dependency_results[0].overall_vulnerability_status = "affected"
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_CONFLICTING_ALIGNMENT"


@pytest.mark.parametrize("stage", ["S3", "S4"])
@pytest.mark.parametrize(
    ("field", "expected_code"),
    [
        ("package_path", "S5_AMBIGUOUS_ALIGNMENT"),
        ("package_name", "S5_MISSING_ALIGNMENT"),
        ("package_version", "S5_MISSING_ALIGNMENT"),
        ("security_match_eligible", "S5_MISSING_ALIGNMENT"),
    ],
)
def test_alignment_fail_closed_on_missing_top_level_identity_field(stage, field, expected_code):
    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    stage_container = osv_result if stage == "S3" else openssf_result
    stage_data = stage_container.dependency_results[0].to_dict()
    del stage_data[field]
    stage_container.dependency_results[0] = stage_data
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == expected_code
    if field != "package_path":
        assert exc.value.details["field"] == field


@pytest.mark.parametrize("stage", ["S3", "S4"])
@pytest.mark.parametrize("field", ["package_name", "package_version", "security_match_eligible"])
def test_alignment_fail_closed_on_none_top_level_identity_field(stage, field):
    parse_result, osv_result, openssf_result = _make_inputs([{"path": "node_modules/a"}])
    stage_result = (osv_result if stage == "S3" else openssf_result).dependency_results[0]
    setattr(stage_result, field, None)
    with pytest.raises(FindingAlignmentError) as exc:
        build_findings(parse_result, osv_result, openssf_result)
    assert exc.value.code == "S5_CONFLICTING_ALIGNMENT"
    assert exc.value.details["field"] == field
    assert exc.value.details["stage_value"] is None
