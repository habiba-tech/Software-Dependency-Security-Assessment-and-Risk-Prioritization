"""Structured models for S5.1–S5.2 severity diagnostics and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Literal

SeverityEntryStatus = Literal[
    "accepted",
    "excluded_unsupported_type",
    "rejected_invalid",
    "rejected_conflict",
]
SeverityRecordStatus = Literal["accepted", "no_valid_severity"]
SeverityReason = Literal[
    "none",
    "missing_or_non_dict_entry",
    "missing_type",
    "unsupported_type",
    "missing_score",
    "malformed_numeric_field",
    "conflicting_numeric_fields",
    "invalid_vector",
    "unsupported_cvss_version",
    "type_version_mismatch",
    "numeric_vector_conflict",
]

SEVERITY_ENTRY_STATUSES: tuple[SeverityEntryStatus, ...] = (
    "accepted",
    "excluded_unsupported_type",
    "rejected_invalid",
    "rejected_conflict",
)


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if is_dataclass(value):
        return asdict(value)
    return value


@dataclass
class SeverityEntryParse:
    index: int
    status: SeverityEntryStatus
    reason: SeverityReason
    score: float | None = None
    declared_type: str | None = None
    metric_version: str | None = None
    label: str | None = None
    source: Any = None
    vector: str | None = None
    numeric_fields: dict[str, Any] = field(default_factory=dict)
    has_supplemental: bool = False
    score_components: dict[str, Any] = field(default_factory=dict)
    raw: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "reason": self.reason,
            "score": self.score,
            "declared_type": self.declared_type,
            "metric_version": self.metric_version,
            "label": self.label,
            "source": _jsonable(self.source),
            "vector": self.vector,
            "numeric_fields": _jsonable(dict(sorted(self.numeric_fields.items()))),
            "has_supplemental": self.has_supplemental,
            "score_components": _jsonable(dict(sorted(self.score_components.items()))),
            "raw": _jsonable(self.raw),
        }


@dataclass
class SeverityParseDiagnostic:
    status: SeverityRecordStatus
    selected_index: int | None = None
    method: str | None = None
    score: float | None = None
    counts: dict[str, int] = field(default_factory=dict)
    reason_counts: dict[str, int] = field(default_factory=dict)
    entries: list[SeverityEntryParse] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "selected_index": self.selected_index,
            "method": self.method,
            "score": self.score,
            "counts": {s: self.counts.get(s, 0) for s in SEVERITY_ENTRY_STATUSES},
            "reason_counts": dict(sorted(self.reason_counts.items())),
            "entries": [entry.to_dict() for entry in self.entries],
        }


@dataclass
class VulnerabilityFinding:
    vuln_id: str
    aliases: list[str]
    affected_status: str
    detail_consistent: bool | None
    detail_consistent_values: list[bool | None]
    assessment_reasons: list[str]
    severity_diagnostic: SeverityParseDiagnostic
    severity_score: float | None
    severity_status: str
    evidence_indexes: list[int] = field(default_factory=list)
    raw_evidence: list[dict[str, Any]] = field(default_factory=list)

    @property
    def has_parsed_severity(self) -> bool:
        return self.severity_score is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "aliases": list(self.aliases),
            "affected_status": self.affected_status,
            "detail_consistent": self.detail_consistent,
            "detail_consistent_values": list(self.detail_consistent_values),
            "assessment_reasons": list(self.assessment_reasons),
            "severity_status": self.severity_status,
            "severity_score": self.severity_score,
            "severity_diagnostic": self.severity_diagnostic.to_dict(),
            "evidence_indexes": list(self.evidence_indexes),
            "raw_evidence": _jsonable(self.raw_evidence),
        }


@dataclass
class Finding:
    package_path: str
    package_name: str | None
    package_version: str | None
    directness: str
    environment: str
    dependency_depth: int | None
    optional: bool | None
    dev_optional: bool
    source_record_index: int
    alignment: dict[str, Any]
    overall_vulnerability_status: str
    overall_malicious_status: str
    has_verified_vulnerability: bool
    has_confirmed_malicious: bool
    is_security_finding: bool
    verified_vulnerability_count: int
    severity_status: str
    s_sev: float | None
    severity_pool: list[float]
    severity_placeholder_applied: bool
    missing_severity_vuln_ids: list[str]
    vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    explanation: list[str] = field(default_factory=list)
    raw_dependency_record: dict[str, Any] = field(default_factory=dict)
    raw_osv_record: dict[str, Any] = field(default_factory=dict)
    raw_openssf_record: dict[str, Any] = field(default_factory=dict)

    @property
    def verified_vulnerabilities(self) -> list[VulnerabilityFinding]:
        return [v for v in self.vulnerabilities if v.affected_status == "affected"]

    @property
    def has_any_parsed_severity(self) -> bool:
        return any(v.has_parsed_severity for v in self.verified_vulnerabilities)

    @property
    def has_missing_verified_severity(self) -> bool:
        return bool(self.missing_severity_vuln_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_path": self.package_path,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "directness": self.directness,
            "environment": self.environment,
            "dependency_depth": self.dependency_depth,
            "optional": self.optional,
            "dev_optional": self.dev_optional,
            "source_record_index": self.source_record_index,
            "alignment": _jsonable(self.alignment),
            "overall_vulnerability_status": self.overall_vulnerability_status,
            "overall_malicious_status": self.overall_malicious_status,
            "has_verified_vulnerability": self.has_verified_vulnerability,
            "has_confirmed_malicious": self.has_confirmed_malicious,
            "is_security_finding": self.is_security_finding,
            "verified_vulnerability_count": self.verified_vulnerability_count,
            "severity_status": self.severity_status,
            "s_sev": self.s_sev,
            "severity_pool": list(self.severity_pool),
            "severity_placeholder_applied": self.severity_placeholder_applied,
            "missing_severity_vuln_ids": list(self.missing_severity_vuln_ids),
            "verified_vulnerability_ids": [v.vuln_id for v in self.verified_vulnerabilities],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "warnings": _jsonable(self.warnings),
            "explanation": list(self.explanation),
            "raw_dependency_record": _jsonable(self.raw_dependency_record),
            "raw_osv_record": _jsonable(self.raw_osv_record),
            "raw_openssf_record": _jsonable(self.raw_openssf_record),
        }


@dataclass
class FindingBuilderResult:
    status: str
    findings: list[Finding]
    counts: dict[str, int] = field(default_factory=dict)
    alignment: dict[str, Any] = field(default_factory=dict)
    warnings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def security_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.is_security_finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "counts": dict(self.counts),
            "alignment": _jsonable(self.alignment),
            "warnings": _jsonable(self.warnings),
        }
