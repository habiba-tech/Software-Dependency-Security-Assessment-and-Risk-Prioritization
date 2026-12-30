"""Finding construction and evidence alignment for S5.2.

Aligns S2, S3 and S4 records by ``package_path``, fails closed on missing,
ambiguous or conflicting alignment, and constructs explainable findings with
raw evidence and CL-2 severity diagnostics preserved.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, is_dataclass
from typing import Any

from .constants import SEVERITY_UNKNOWN_PLACEHOLDER
from .finding_models import (
    Finding,
    FindingBuilderResult,
    SeverityParseDiagnostic,
    VulnerabilityFinding,
    _jsonable,
)
from .severity_parser import parse_vulnerability_severity

_STAGE_TOP_LEVEL_FIELDS = (
    "package_path",
    "package_name",
    "package_version",
    "security_match_eligible",
)

_IDENTITY_FIELDS = (
    "package_path",
    "package_name",
    "package_version",
    "directness",
    "environment",
    "dependency_depth",
    "security_match_eligible",
    "record_status",
)


class FindingAlignmentError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        package_path: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.package_path = package_path
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "package_path": self.package_path,
            "details": _jsonable(self.details),
        }


def _value(record: Any, name: str, default: Any = None) -> Any:
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _as_dict(record: Any) -> dict[str, Any]:
    if hasattr(record, "to_dict") and callable(record.to_dict):
        return record.to_dict()
    if is_dataclass(record):
        return asdict(record)
    if isinstance(record, dict):
        return deepcopy(record)
    return {"value": repr(record)}


def _unique_ordered(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if isinstance(value, str) and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _validate_stage_inputs(
    parse_result: Any,
    osv_result: Any,
    openssf_result: Any,
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    parse_status = _value(parse_result, "status")
    parse_valid = parse_status == "parsed" or _value(parse_result, "is_valid") is True
    if not parse_valid:
        errors.append(FindingAlignmentError("S5_PARSE_INPUT_INVALID", "S5.2 requires a valid S2 DependencyParseResult").to_dict())
    elif not isinstance(_value(parse_result, "records"), (list, tuple)):
        errors.append(FindingAlignmentError("S5_PARSE_INPUT_INVALID", "S2 parse result has no records list").to_dict())

    for stage, result in (("S3", osv_result), ("S4", openssf_result)):
        status = _value(result, "status")
        if status not in ("completed", "completed_with_errors"):
            errors.append(
                FindingAlignmentError(
                    "S5_ENRICHMENT_INPUT_INVALID",
                    f"S5.2 requires a completed {stage} enrichment result",
                    details={"stage": stage, "status": status},
                ).to_dict()
            )
        elif not isinstance(_value(result, "dependency_results"), (list, tuple)):
            errors.append(
                FindingAlignmentError(
                    "S5_ENRICHMENT_INPUT_INVALID",
                    f"{stage} enrichment result has no dependency_results list",
                    details={"stage": stage},
                ).to_dict()
            )
    return errors


def _index_by_path(records: Any, stage: str) -> dict[str, tuple[int, dict[str, Any]]]:
    index: dict[str, tuple[int, dict[str, Any]]] = {}
    for position, item in enumerate(records):
        data = _as_dict(item)
        path = data.get("package_path")
        if not isinstance(path, str) or not path:
            raise FindingAlignmentError(
                "S5_AMBIGUOUS_ALIGNMENT",
                f"{stage} dependency result has missing or invalid package_path",
                details={"stage": stage, "position": position, "package_path": path},
            )
        if path in index:
            raise FindingAlignmentError(
                "S5_AMBIGUOUS_ALIGNMENT",
                f"{stage} dependency result has duplicate package_path",
                package_path=path,
                details={"stage": stage, "positions": [index[path][0], position]},
            )
        index[path] = (position, data)
    return index


def _check_identity(
    *,
    s2_index: int,
    s2_data: dict[str, Any],
    stage: str,
    stage_index: int,
    stage_data: dict[str, Any],
) -> dict[str, Any]:
    path = str(s2_data.get("package_path", ""))
    source_record = stage_data.get("source_record")
    if not isinstance(source_record, dict) or not source_record:
        raise FindingAlignmentError(
            "S5_MISSING_ALIGNMENT",
            f"{stage} result is missing source_record identity evidence",
            package_path=path,
            details={"stage": stage, "stage_index": stage_index, "s2_index": s2_index},
        )
    checks: dict[str, Any] = {"stage": stage, "stage_index": stage_index, "s2_index": s2_index, "fields": {}}
    for name in _IDENTITY_FIELDS:
        s2_value = s2_data.get(name)
        source_value = source_record.get(name)
        if name in _STAGE_TOP_LEVEL_FIELDS:
            if name not in stage_data:
                raise FindingAlignmentError(
                    "S5_MISSING_ALIGNMENT",
                    f"{stage} result is missing top-level identity field '{name}'",
                    package_path=path,
                    details={
                        "stage": stage,
                        "stage_index": stage_index,
                        "s2_index": s2_index,
                        "field": name,
                    },
                )
            stage_value = stage_data[name]
        else:
            stage_value = s2_value
        if stage_value != s2_value or source_value != s2_value:
            raise FindingAlignmentError(
                "S5_CONFLICTING_ALIGNMENT",
                f"{stage} alignment identity conflict on field '{name}'",
                package_path=path,
                details={
                    "stage": stage,
                    "field": name,
                    "s2_value": _jsonable(s2_value),
                    "stage_value": _jsonable(stage_value),
                    "source_record_value": _jsonable(source_value),
                },
            )
        checks["fields"][name] = _jsonable(s2_value)
    return checks


def _collect_vulnerabilities(
    *,
    s2_index: int,
    path: str,
    osv_data: dict[str, Any],
    osv_index: int,
) -> list[VulnerabilityFinding]:
    assessments_raw = osv_data.get("affected_assessments") or []
    evidence_raw = osv_data.get("vulnerabilities") or []
    if not isinstance(assessments_raw, (list, tuple)) or not isinstance(evidence_raw, (list, tuple)):
        raise FindingAlignmentError(
            "S5_CONFLICTING_ALIGNMENT",
            "S3 vulnerability evidence or affected assessments is malformed",
            package_path=path,
            details={"s2_index": s2_index, "osv_index": osv_index},
        )

    assessments: dict[str, list[dict[str, Any]]] = {}
    for position, item in enumerate(assessments_raw):
        assessment = _as_dict(item)
        vuln_id = assessment.get("vuln_id")
        if not isinstance(vuln_id, str) or not vuln_id:
            raise FindingAlignmentError(
                "S5_CONFLICTING_ALIGNMENT",
                "S3 affected assessment has missing vuln_id",
                package_path=path,
                details={"osv_index": osv_index, "position": position},
            )
        assessments.setdefault(vuln_id, []).append(assessment)

    grouped: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for position, item in enumerate(evidence_raw):
        evidence = _as_dict(item)
        vuln_id = evidence.get("vuln_id")
        if not isinstance(vuln_id, str) or not vuln_id:
            raise FindingAlignmentError(
                "S5_CONFLICTING_ALIGNMENT",
                "S3 vulnerability evidence has missing vuln_id",
                package_path=path,
                details={"osv_index": osv_index, "position": position},
            )
        if vuln_id not in assessments:
            raise FindingAlignmentError(
                "S5_MISSING_ALIGNMENT",
                "S3 vulnerability evidence has no affected assessment",
                package_path=path,
                details={"osv_index": osv_index, "vuln_id": vuln_id, "evidence_index": position},
            )
        grouped.setdefault(vuln_id, []).append((position, evidence))

    for vuln_id in assessments:
        if vuln_id not in grouped:
            raise FindingAlignmentError(
                "S5_MISSING_ALIGNMENT",
                "S3 affected assessment has no vulnerability evidence",
                package_path=path,
                details={"osv_index": osv_index, "vuln_id": vuln_id},
            )

    results: list[VulnerabilityFinding] = []
    for vuln_id, entries in grouped.items():
        assessment_list = assessments[vuln_id]
        statuses = _unique_ordered(
            [str(a.get("affected_status")) for a in assessment_list if a.get("affected_status") is not None]
        )
        if len(statuses) > 1:
            raise FindingAlignmentError(
                "S5_CONFLICTING_ALIGNMENT",
                "Conflicting affected_status values for the same source vuln_id",
                package_path=path,
                details={"osv_index": osv_index, "vuln_id": vuln_id, "statuses": statuses},
            )
        affected_status = statuses[0] if statuses else "unknown"
        detail_values = [a.get("detail_consistent") for a in assessment_list]
        if any(v is False for v in detail_values):
            detail_consistent: bool | None = False
        elif any(v is None for v in detail_values):
            detail_consistent = None
        else:
            detail_consistent = True
        reasons = _unique_ordered([str(a.get("reason")) for a in assessment_list if a.get("reason") is not None])
        aliases: list[str] = []
        severity_entries: list[Any] = []
        raw_evidence: list[dict[str, Any]] = []
        evidence_indexes: list[int] = []
        for evidence_index, evidence in entries:
            raw_evidence.append(evidence)
            evidence_indexes.append(evidence_index)
            raw_aliases = evidence.get("aliases")
            if isinstance(raw_aliases, (list, tuple)):
                aliases.extend([a for a in raw_aliases if isinstance(a, str)])
            raw_severity = evidence.get("severity")
            if isinstance(raw_severity, (list, tuple)):
                severity_entries.extend(raw_severity)
        aliases = _unique_ordered(aliases)
        diagnostic: SeverityParseDiagnostic = parse_vulnerability_severity(severity_entries)
        results.append(
            VulnerabilityFinding(
                vuln_id=vuln_id,
                aliases=aliases,
                affected_status=affected_status,
                detail_consistent=detail_consistent,
                detail_consistent_values=detail_values,
                assessment_reasons=reasons,
                severity_diagnostic=diagnostic,
                severity_score=diagnostic.score,
                severity_status="parsed" if diagnostic.score is not None else "missing",
                evidence_indexes=evidence_indexes,
                raw_evidence=raw_evidence,
            )
        )
    return results


def _stage_warnings(data: dict[str, Any], stage: str) -> list[dict[str, Any]]:
    warnings: list[dict[str, Any]] = []
    for kind in ("warnings", "errors"):
        for item in data.get(kind) or []:
            entry = _as_dict(item)
            entry["stage"] = stage
            entry["stage_kind"] = kind
            warnings.append(_jsonable(entry))
    return warnings


def _build_finding(
    *,
    s2_index: int,
    s2_data: dict[str, Any],
    osv_index: int,
    osv_data: dict[str, Any],
    openssf_index: int,
    openssf_data: dict[str, Any],
    identity_checks: list[dict[str, Any]],
) -> Finding:
    path = str(s2_data.get("package_path", ""))
    vulnerabilities = _collect_vulnerabilities(
        s2_index=s2_index,
        path=path,
        osv_data=osv_data,
        osv_index=osv_index,
    )
    verified = [v for v in vulnerabilities if v.affected_status == "affected"]
    osv_status = str(osv_data.get("overall_vulnerability_status", "unknown"))
    openssf_status = str(openssf_data.get("overall_malicious_status", "unknown"))
    if (osv_status == "affected") != bool(verified):
        raise FindingAlignmentError(
            "S5_CONFLICTING_ALIGNMENT",
            "S3 overall vulnerability status conflicts with verified affected assessments",
            package_path=path,
            details={
                "overall_vulnerability_status": osv_status,
                "verified_vuln_ids": [v.vuln_id for v in verified],
            },
        )

    has_verified_vulnerability = osv_status == "affected" and bool(verified)
    has_confirmed_malicious = openssf_status == "confirmed_malicious"
    is_security_finding = has_verified_vulnerability or has_confirmed_malicious

    warnings: list[dict[str, Any]] = []
    warnings.extend(_stage_warnings(osv_data, "S3"))
    warnings.extend(_stage_warnings(openssf_data, "S4"))
    explanation: list[str] = [
        f"overall_vulnerability_status={osv_status}",
        f"overall_malicious_status={openssf_status}",
    ]

    severity_pool: list[float] = []
    missing_severity_vuln_ids: list[str] = []
    placeholder_applied = False
    if has_verified_vulnerability:
        for vuln in verified:
            if vuln.severity_score is None:
                severity_pool.append(SEVERITY_UNKNOWN_PLACEHOLDER)
                missing_severity_vuln_ids.append(vuln.vuln_id)
                placeholder_applied = True
            else:
                severity_pool.append(vuln.severity_score)
            if vuln.detail_consistent is False:
                warning = {
                    "code": "S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT",
                    "stage": "S5",
                    "message": "Verified affected vulnerability has inconsistent OSV detail; positive match and warning preserved (CL-5)",
                    "vuln_id": vuln.vuln_id,
                }
                warnings.append(warning)
                explanation.append(f"detail_inconsistent_warning:{vuln.vuln_id}")
            elif vuln.detail_consistent is None:
                warning = {
                    "code": "S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE",
                    "stage": "S5",
                    "message": "Verified affected vulnerability has unavailable OSV detail; positive match and limitation preserved (CL-5)",
                    "vuln_id": vuln.vuln_id,
                }
                warnings.append(warning)
                explanation.append(f"detail_unavailable_limitation:{vuln.vuln_id}")
        s_sev = max(severity_pool)
        if not any(v.has_parsed_severity for v in verified):
            severity_status = "missing_severity_placeholder"
        elif placeholder_applied:
            severity_status = "mixed_parsed_and_missing_severity"
        else:
            severity_status = "parsed"
        explanation.append(f"severity_aggregation=max_over_verified_affected_vuln_ids:{s_sev:.1f}")
        if placeholder_applied:
            explanation.append(
                "severity_unknown_placeholder_applied_to=" + ",".join(missing_severity_vuln_ids)
            )
            explanation.append("original_missing_severity_status_preserved")
    elif has_confirmed_malicious:
        s_sev = 0.0
        severity_status = "no_verified_vulnerability"
        explanation.append("malicious_only_finding:score_a_zero_eligible_in_a_b_c_rankings")
    else:
        s_sev = None
        severity_status = "no_verified_vulnerability"
        explanation.append("not_a_security_finding:context_alone_never_creates_finding")

    if has_confirmed_malicious:
        explanation.append("confirmed_malicious_from_s4_status")

    return Finding(
        package_path=path,
        package_name=s2_data.get("package_name"),
        package_version=s2_data.get("package_version"),
        directness=str(s2_data.get("directness", "unknown")),
        environment=str(s2_data.get("environment", "unknown")),
        dependency_depth=s2_data.get("dependency_depth"),
        optional=s2_data.get("optional"),
        dev_optional=bool(s2_data.get("dev_optional", False)),
        source_record_index=s2_index,
        alignment={
            "s2_index": s2_index,
            "osv_index": osv_index,
            "openssf_index": openssf_index,
            "key": "package_path",
            "identity_checks": identity_checks,
        },
        overall_vulnerability_status=osv_status,
        overall_malicious_status=openssf_status,
        has_verified_vulnerability=has_verified_vulnerability,
        has_confirmed_malicious=has_confirmed_malicious,
        is_security_finding=is_security_finding,
        verified_vulnerability_count=len(verified),
        severity_status=severity_status,
        s_sev=s_sev,
        severity_pool=severity_pool,
        severity_placeholder_applied=placeholder_applied,
        missing_severity_vuln_ids=missing_severity_vuln_ids,
        vulnerabilities=vulnerabilities,
        warnings=warnings,
        explanation=explanation,
        raw_dependency_record=_jsonable(s2_data),
        raw_osv_record=_jsonable(osv_data),
        raw_openssf_record=_jsonable(openssf_data),
    )


def build_findings(
    parse_result: Any,
    osv_result: Any,
    openssf_result: Any,
) -> FindingBuilderResult:
    """Construct aligned findings in S2 dependency order; fail closed on conflicts."""

    input_errors = _validate_stage_inputs(parse_result, osv_result, openssf_result)
    if input_errors:
        raise FindingAlignmentError(
            input_errors[0]["code"],
            input_errors[0]["message"],
            details={"all_errors": input_errors},
        )

    s2_records = list(_value(parse_result, "records", []))
    osv_index = _index_by_path(_value(osv_result, "dependency_results", []), "S3")
    openssf_index = _index_by_path(_value(openssf_result, "dependency_results", []), "S4")

    s2_paths: list[str] = []
    for position, record in enumerate(s2_records):
        data = _as_dict(record)
        path = data.get("package_path")
        if not isinstance(path, str) or not path:
            raise FindingAlignmentError(
                "S5_AMBIGUOUS_ALIGNMENT",
                "S2 dependency record has missing or invalid package_path",
                details={"s2_index": position, "package_path": path},
            )
        if path in s2_paths:
            raise FindingAlignmentError(
                "S5_AMBIGUOUS_ALIGNMENT",
                "S2 dependency records contain duplicate package_path",
                package_path=path,
                details={"s2_indexes": [s2_paths.index(path), position]},
            )
        s2_paths.append(path)

    for stage, stage_index in (("S3", osv_index), ("S4", openssf_index)):
        missing = [p for p in s2_paths if p not in stage_index]
        extra = [p for p in stage_index if p not in s2_paths]
        if missing or extra:
            raise FindingAlignmentError(
                "S5_MISSING_ALIGNMENT",
                f"{stage} dependency results do not align with S2 dependency paths",
                details={"stage": stage, "missing_paths": missing, "unexpected_paths": extra},
            )

    findings: list[Finding] = []
    for s2_index, record in enumerate(s2_records):
        s2_data = _as_dict(record)
        path = s2_data["package_path"]
        osv_pos, osv_data = osv_index[path]
        openssf_pos, openssf_data = openssf_index[path]
        checks = [
            _check_identity(
                s2_index=s2_index,
                s2_data=s2_data,
                stage="S3",
                stage_index=osv_pos,
                stage_data=osv_data,
            ),
            _check_identity(
                s2_index=s2_index,
                s2_data=s2_data,
                stage="S4",
                stage_index=openssf_pos,
                stage_data=openssf_data,
            ),
        ]
        findings.append(
            _build_finding(
                s2_index=s2_index,
                s2_data=s2_data,
                osv_index=osv_pos,
                osv_data=osv_data,
                openssf_index=openssf_pos,
                openssf_data=openssf_data,
                identity_checks=checks,
            )
        )

    security_findings = [f for f in findings if f.is_security_finding]
    counts = {
        "total_aligned_dependencies": len(findings),
        "security_findings": len(security_findings),
        "non_security_dependencies": len(findings) - len(security_findings),
        "verified_vulnerability_findings": sum(1 for f in findings if f.has_verified_vulnerability),
        "confirmed_malicious_findings": sum(1 for f in findings if f.has_confirmed_malicious),
        "malicious_only_findings": sum(
            1 for f in findings if f.has_confirmed_malicious and not f.has_verified_vulnerability
        ),
        "mixed_vulnerability_and_malicious_findings": sum(
            1 for f in findings if f.has_confirmed_malicious and f.has_verified_vulnerability
        ),
        "findings_with_missing_verified_severity": sum(
            1 for f in findings if f.has_missing_verified_severity
        ),
        "unique_deduplicated_vulnerabilities": sum(
            len({v.vuln_id for v in f.vulnerabilities}) for f in findings
        ),
    }
    return FindingBuilderResult(
        status="completed",
        findings=findings,
        counts=counts,
        alignment={
            "alignment_key": "package_path",
            "order_preserved_from": "S2",
            "identity_fields": list(_IDENTITY_FIELDS),
            "source_record_checked": True,
        },
        warnings=[],
    )
