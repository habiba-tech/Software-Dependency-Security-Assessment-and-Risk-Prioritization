from __future__ import annotations

from copy import deepcopy
import json

from dep_risk.input_validation import ValidationResult
from dep_risk.pipeline import assess_dependencies
from test_finding_builder import _make_inputs


def _validation(status: str = "valid") -> ValidationResult:
    return ValidationResult(
        status=status,
        project_path="proj",
        manifest_path="proj/package.json",
        lockfile_path="proj/package-lock.json",
        lockfile_version=3,
    )


def _sample_pipeline_inputs():
    parse_result, osv_result, openssf_result = _make_inputs(
        [
            {
                "path": "node_modules/a",
                "name": "a",
                "version": "1.0.0",
                "depth": 1,
                "evidence": [
                    {"vuln_id": "GHSA-A1", "severity": [{"type": "CVSS_V3", "score": 8.1}]},
                    {"vuln_id": "GHSA-A2", "severity": [{"type": "CVSS_V3", "score": 4.2}]},
                ],
            },
            {
                "path": "node_modules/b",
                "name": "b",
                "version": "2.0.0",
                "directness": "transitive",
                "environment": "development",
                "evidence": [{"vuln_id": "GHSA-B1", "detail_consistent": False, "severity": [{"type": "CVSS_V3", "score": 7.5}]}],
                "malicious_status": "confirmed_malicious",
            },
            {"path": "node_modules/c", "name": "c", "version": "3.0.0", "malicious_status": "confirmed_malicious"},
            {
                "path": "node_modules/d",
                "name": "d",
                "version": "4.0.0",
                "evidence": [{"vuln_id": "GHSA-D1", "severity": [{"type": "CVSS_V2", "score": 9.8}]}],
                "malicious_status": "confirmed_malicious",
            },
            {"path": "node_modules/clean", "name": "clean", "version": "1.0.0"},
        ]
    )
    return _validation(), parse_result, osv_result, openssf_result


def test_pipeline_full_run_structured_serializable_and_reproducible():
    inputs = _sample_pipeline_inputs()
    result = assess_dependencies(*inputs, run_sensitivity=True)
    assert result["assessment_status"] == "completed"
    assert json.dumps(result, sort_keys=True)
    assert result["counts"]["total_aligned_dependencies"] == 5
    assert result["counts"]["security_findings"] == 4
    assert result["counts"]["ranked_security_findings"] == 4

    findings = result["findings"]["findings"]
    assert [f["package_path"] for f in findings] == [
        "node_modules/a", "node_modules/b", "node_modules/c", "node_modules/d", "node_modules/clean"
    ]
    assert findings[3]["severity_status"] == "missing_severity_placeholder"
    assert findings[3]["s_sev"] == 2.0
    assert findings[3]["has_confirmed_malicious"] is True
    assert any(w["code"] == "S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT" for w in findings[1]["warnings"])

    for approach in ("A", "B", "C"):
        assert len(result["scoring"]["approaches"][approach]) == 4
    assert result["evaluation"]["RQ1"]["status"] == "not_evaluated"
    assert result["evaluation"]["RQ2"]["same_findings_across_approaches"] is True
    assert result["evaluation"]["RQ3"]["status"] == "evaluated"

    variants = result["sensitivity"]["variants"]
    assert len(variants) == 15
    assert [v["variant_id"] for v in variants] == [
        "SA1", "SA2", "SA3", "SA4", "SA5", "SA6", "SA7", "SA8",
        "SA9_MAL_25", "SA9_MAL_30", "SA9_MAL_40", "SA9_MAL_50",
        "SA10_CONTEXT_5", "SA10_CONTEXT_10", "SA10_CONTEXT_15",
    ]
    sa5 = next(v for v in variants if v["variant_id"] == "SA5")
    assert sa5["evaluation"]["MissingBaselineTop5Count"] == 1
    assert sa5["evaluation"]["MeanRankShift@5"] is None
    assert sa5["evaluation"]["MaxRankShift@5"] is None
    assert sa5["evaluation"]["sa5_excluded_count"] == 1
    assert sa5["unranked_or_excluded"][0]["package_path"] == "node_modules/d"
    sa6 = next(v for v in variants if v["variant_id"] == "SA6")
    assert sa6["evaluation"]["sa6_unranked_count"] == 2
    assert all(
        item["status"] == "unranked_missing_severity" and item["score"] is None
        for item in sa6["unranked_or_excluded"]
    )

    assert json.dumps(result, sort_keys=True) == json.dumps(assess_dependencies(*inputs, run_sensitivity=True), sort_keys=True)


def test_pipeline_without_sensitivity():
    result = assess_dependencies(*_sample_pipeline_inputs(), run_sensitivity=False)
    assert result["assessment_status"] == "completed"
    assert result["sensitivity"] == {"status": "not_requested"}
    assert result["counts"]["sensitivity_variants"] == 0


def test_pipeline_invalid_s1_and_s3_fail_closed():
    validation, parse_result, osv_result, openssf_result = _sample_pipeline_inputs()
    invalid_s1 = assess_dependencies(_validation("invalid"), parse_result, osv_result, openssf_result)
    assert invalid_s1["assessment_status"] == "invalid_input"
    assert {"code": "S5_S1_INVALID"} in invalid_s1["errors"] or invalid_s1["errors"][0]["code"] == "S5_S1_INVALID"
    assert invalid_s1["findings"]["findings"] == []

    bad_osv = deepcopy(osv_result)
    bad_osv.status = "invalid_input"
    invalid_s3 = assess_dependencies(validation, parse_result, bad_osv, openssf_result)
    assert invalid_s3["assessment_status"] == "invalid_input"
    assert any(e["code"] == "S5_S3_INVALID" for e in invalid_s3["errors"])


def test_pipeline_alignment_failure_returns_structured_error():
    validation, parse_result, osv_result, openssf_result = _sample_pipeline_inputs()
    osv_result.dependency_results.pop()
    failed = assess_dependencies(validation, parse_result, osv_result, openssf_result)
    assert failed["assessment_status"] == "alignment_failed"
    assert failed["errors"][0]["code"] == "S5_MISSING_ALIGNMENT"
    assert json.dumps(failed, sort_keys=True)
