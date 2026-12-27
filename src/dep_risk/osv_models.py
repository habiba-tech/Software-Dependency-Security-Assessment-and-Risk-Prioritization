"""Structured models for OSV vulnerability intelligence integration (S3).

These models serialize OSV query evidence and preserve original S2 dependency
records. No risk scoring is implemented.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

QueryStatus = Literal["success", "error", "not_checked", "offline_cache_miss"]
OverallVulnerabilityStatus = Literal[
    "affected", "no_known_vulnerabilities", "unknown", "not_checked", "error"
]
CheckStatus = Literal["checked", "not_checked", "checked_with_errors"]
DetailStatus = Literal[
    "fetched",
    "error",
    "cache_hit",
    "offline_cache_miss",
    "stale_cache_refreshed",
    "stale_cache_hit",
    "not_requested",
]
AffectedStatus = Literal["affected", "not_affected", "unknown"]
MatchMethod = Literal["osv_query_version_match", "range_analysis", "inconclusive"]
SourceKind = Literal["live_api", "cache", "mixed", "none"]


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


@dataclass
class ErrorRecord:
    code: str
    message: str
    context: dict[str, Any] = field(default_factory=dict)
    retryable: bool = False
    http_status: int | None = None
    source_url: str | None = None
    timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "context": _jsonable(self.context),
            "retryable": self.retryable,
            "http_status": self.http_status,
            "source_url": self.source_url,
            "timestamp": self.timestamp,
        }


@dataclass
class OSVQuery:
    ecosystem: str
    package_name: str
    package_version: str
    query_key: str
    source_record_indexes: list[int] = field(default_factory=list)
    source_package_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.package_name,
            "version": self.package_version,
            "query_key": self.query_key,
            "source_record_indexes": list(self.source_record_indexes),
            "source_package_paths": list(self.source_package_paths),
        }

    def to_osv_payload(self, page_token: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "package": {"ecosystem": self.ecosystem, "name": self.package_name},
            "version": self.package_version,
        }
        if page_token:
            payload["page_token"] = page_token
        return payload


@dataclass
class VulnIDRef:
    vuln_id: str
    modified: str | None
    page_index: int

    def to_dict(self) -> dict[str, Any]:
        return {"vuln_id": self.vuln_id, "modified": self.modified, "page_index": self.page_index}


@dataclass
class QueryPageRequest:
    query_key: str
    package_name: str
    package_version: str
    page_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_key": self.query_key,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "page_token": self.page_token,
        }


@dataclass
class QueryPageResult:
    query_key: str
    page_index: int
    vuln_refs: list[VulnIDRef] = field(default_factory=list)
    next_page_token: str | None = None
    source: str = "live_api"
    retrieved_at: str | None = None
    raw_result_present: bool = True
    raw_vulns_present: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_key": self.query_key,
            "page_index": self.page_index,
            "vuln_refs": [r.to_dict() for r in self.vuln_refs],
            "next_page_token": self.next_page_token,
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "raw_result_present": self.raw_result_present,
            "raw_vulns_present": self.raw_vulns_present,
        }


@dataclass
class OSVQueryResult:
    query_key: str
    query_status: QueryStatus
    vuln_ids: list[str] = field(default_factory=list)
    vuln_refs: list[VulnIDRef] = field(default_factory=list)
    vuln_ids_by_page: list[list[str]] = field(default_factory=list)
    pages_fetched: int = 0
    next_page_tokens_seen: list[str] = field(default_factory=list)
    pagination_complete: bool = True
    pagination_truncated: bool = False
    stale_used: bool = False
    stale_reasons: list[str] = field(default_factory=list)
    error: ErrorRecord | None = None
    source: SourceKind = "none"
    retrieved_at_first: str | None = None
    retrieved_at_last: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_key": self.query_key,
            "query_status": self.query_status,
            "vuln_ids": list(self.vuln_ids),
            "vuln_refs": [r.to_dict() for r in self.vuln_refs],
            "vuln_ids_by_page": [list(p) for p in self.vuln_ids_by_page],
            "pages_fetched": self.pages_fetched,
            "next_page_tokens_seen": list(self.next_page_tokens_seen),
            "pagination_complete": self.pagination_complete,
            "pagination_truncated": self.pagination_truncated,
            "stale_used": self.stale_used,
            "stale_reasons": list(self.stale_reasons),
            "error": self.error.to_dict() if self.error else None,
            "source": self.source,
            "retrieved_at_first": self.retrieved_at_first,
            "retrieved_at_last": self.retrieved_at_last,
        }


@dataclass
class VulnerabilityEvidence:
    vuln_id: str
    aliases: list[str] = field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    severity: list[dict[str, Any]] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    published: str | None = None
    modified: str | None = None
    querybatch_modified: str | None = None
    withdrawn: str | None = None
    database_specific: dict[str, Any] | None = None
    ecosystem_specific: dict[str, Any] | None = None
    schema_version: str | None = None
    source: str = "live_api"
    retrieved_at: str | None = None
    detail_status: DetailStatus = "fetched"
    detail_error: ErrorRecord | None = None
    detail_stale_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "aliases": list(self.aliases),
            "summary": self.summary,
            "details": self.details,
            "severity": _jsonable(self.severity),
            "affected": _jsonable(self.affected),
            "references": _jsonable(self.references),
            "published": self.published,
            "modified": self.modified,
            "querybatch_modified": self.querybatch_modified,
            "withdrawn": self.withdrawn,
            "database_specific": _jsonable(self.database_specific),
            "ecosystem_specific": _jsonable(self.ecosystem_specific),
            "schema_version": self.schema_version,
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "detail_status": self.detail_status,
            "detail_error": self.detail_error.to_dict() if self.detail_error else None,
            "detail_stale_reason": self.detail_stale_reason,
        }


@dataclass
class AffectedVersionAssessment:
    vuln_id: str
    affected_status: AffectedStatus
    reason: str
    matched_ecosystem: str | None = None
    matched_package_name: str | None = None
    match_method: MatchMethod = "osv_query_version_match"
    detail_consistent: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "affected_status": self.affected_status,
            "reason": self.reason,
            "matched_ecosystem": self.matched_ecosystem,
            "matched_package_name": self.matched_package_name,
            "match_method": self.match_method,
            "detail_consistent": self.detail_consistent,
        }


@dataclass
class DependencyOSVResult:
    package_path: str
    package_name: str | None
    package_version: str | None
    security_match_eligible: bool
    check_status: CheckStatus
    query_status: QueryStatus
    not_checked_reason: str | None
    pagination_complete: bool | None
    vulnerabilities: list[VulnerabilityEvidence] = field(default_factory=list)
    affected_assessments: list[AffectedVersionAssessment] = field(default_factory=list)
    overall_vulnerability_status: OverallVulnerabilityStatus = "unknown"
    stale_used: bool = False
    stale_reasons: list[str] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    warnings: list[ErrorRecord] = field(default_factory=list)
    source_record: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_path": self.package_path,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "security_match_eligible": self.security_match_eligible,
            "check_status": self.check_status,
            "query_status": self.query_status,
            "not_checked_reason": self.not_checked_reason,
            "pagination_complete": self.pagination_complete,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "affected_assessments": [a.to_dict() for a in self.affected_assessments],
            "overall_vulnerability_status": self.overall_vulnerability_status,
            "stale_used": self.stale_used,
            "stale_reasons": list(self.stale_reasons),
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "source_record": _jsonable(self.source_record),
        }


@dataclass
class OSVEnrichmentResult:
    status: Literal["completed", "completed_with_errors", "invalid_input"]
    assessment_timestamp: str
    osv_api_base_url: str
    cache: dict[str, Any] = field(default_factory=dict)
    dependency_results: list[DependencyOSVResult] = field(default_factory=list)
    query_cache_index: list[dict[str, Any]] = field(default_factory=list)
    detail_cache_index: list[dict[str, Any]] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    warnings: list[ErrorRecord] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    detail_limit: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "assessment_timestamp": self.assessment_timestamp,
            "source": {
                "provider": "osv",
                "api_base_url": self.osv_api_base_url,
                "version_match_semantics": "osv_reported_upstream_fuzzy_match",
            },
            "cache": _jsonable(self.cache),
            "dependency_results": [r.to_dict() for r in self.dependency_results],
            "query_cache_index": _jsonable(self.query_cache_index),
            "detail_cache_index": _jsonable(self.detail_cache_index),
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "counts": dict(self.counts),
            "detail_limit": _jsonable(self.detail_limit),
        }
