"""OpenSSF malicious-package enrichment (S4).

Consumes S2 DependencyParseResult. No OSV merging, no scoring, no package execution.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any

from .openssf_client import ErrorRecord, OpenSSFClient, OpenSSFClientConfigurationError, OpenSSFClientError, utc_now_iso, validate_index_schema


def _now_iso() -> str:
    return utc_now_iso()


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


def _as_dict_record(record: Any) -> dict[str, Any]:
    if hasattr(record, "to_dict"):
        return record.to_dict()  # type: ignore[no-any-return]
    if is_dataclass(record):
        return asdict(record)
    if isinstance(record, dict):
        return dict(record)
    return {"value": repr(record)}


def _record_value(record: Any, name: str, default: Any = None) -> Any:
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _is_valid_parse_result(parse_result: Any) -> bool:
    status = _record_value(parse_result, "status")
    if status != "parsed" and _record_value(parse_result, "is_valid") is not True:
        return False
    records = _record_value(parse_result, "records", None)
    return isinstance(records, (list, tuple))


def _not_checked_reason(record: dict[str, Any]) -> str:
    if record.get("is_local_link") is True:
        return "local_link_not_eligible_for_external_matching"
    if record.get("is_peer") is True and not record.get("is_installed", False):
        return "uninstalled_peer_not_installed_dependency"
    name = record.get("package_name")
    version = record.get("package_version")
    if not isinstance(name, str) or not name.strip():
        return "missing_or_unresolved_package_name"
    if not isinstance(version, str) or not version.strip():
        return "missing_or_invalid_version"
    if record.get("security_match_eligible") is not True:
        return "record_not_security_match_eligible"
    return "not_eligible_for_openssf_check"


@dataclass
class MaliciousMatchEvidence:
    record_id: str
    package_name: str
    ecosystem: str
    affected_versions: list[str] = field(default_factory=list)
    has_ranges: bool = False
    version_match: str = "unknown"  # exact_version_match|inconclusive|not_matched
    match_reason: str = ""
    modified: str | None = None
    published: str | None = None
    withdrawn: str | None = None
    aliases: list[str] = field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    source_path: str | None = None
    record_sha256: str | None = None
    withdrawn_path: bool = False
    origins: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "package_name": self.package_name,
            "ecosystem": self.ecosystem,
            "affected_versions": list(self.affected_versions),
            "has_ranges": self.has_ranges,
            "version_match": self.version_match,
            "match_reason": self.match_reason,
            "modified": self.modified,
            "published": self.published,
            "withdrawn": self.withdrawn,
            "aliases": list(self.aliases),
            "summary": self.summary,
            "details": self.details,
            "source_path": self.source_path,
            "record_sha256": self.record_sha256,
            "withdrawn_path": self.withdrawn_path,
            "origins": _jsonable(self.origins),
            "references": _jsonable(self.references),
        }


@dataclass
class DependencyMaliciousResult:
    package_path: str
    package_name: str | None
    package_version: str | None
    security_match_eligible: bool
    check_status: str  # checked|checked_with_errors|not_checked
    overall_malicious_status: str  # confirmed_malicious|not_found_in_snapshot|unknown|not_checked|error
    not_checked_reason: str | None
    match_reason: str
    matches: list[MaliciousMatchEvidence] = field(default_factory=list)
    candidate_records: list[MaliciousMatchEvidence] = field(default_factory=list)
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
            "overall_malicious_status": self.overall_malicious_status,
            "not_checked_reason": self.not_checked_reason,
            "match_reason": self.match_reason,
            "matches": [m.to_dict() for m in self.matches],
            "candidate_records": [c.to_dict() for c in self.candidate_records],
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "source_record": _jsonable(self.source_record),
        }


@dataclass
class OpenSSFMaliciousEnrichmentResult:
    status: str  # completed|completed_with_errors|invalid_input
    assessment_timestamp: str
    source: dict[str, Any] = field(default_factory=dict)
    snapshot: dict[str, Any] = field(default_factory=dict)
    cache: dict[str, Any] = field(default_factory=dict)
    dependency_results: list[DependencyMaliciousResult] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    warnings: list[ErrorRecord] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "assessment_timestamp": self.assessment_timestamp,
            "source": _jsonable(self.source),
            "snapshot": _jsonable(self.snapshot),
            "cache": _jsonable(self.cache),
            "dependency_results": [r.to_dict() for r in self.dependency_results],
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "counts": dict(self.counts),
        }


def _record_to_evidence(record: dict[str, Any], *, version_match: str, match_reason: str) -> MaliciousMatchEvidence:
    return MaliciousMatchEvidence(
        record_id=str(record.get("record_id") or ""),
        package_name=str(record.get("package_name") or ""),
        ecosystem=str(record.get("ecosystem") or "npm"),
        affected_versions=[v for v in record.get("affected_versions", []) if isinstance(v, str)],
        has_ranges=bool(record.get("has_ranges")),
        version_match=version_match,
        match_reason=match_reason,
        modified=record.get("modified") if isinstance(record.get("modified"), str) else None,
        published=record.get("published") if isinstance(record.get("published"), str) else None,
        withdrawn=record.get("withdrawn") if isinstance(record.get("withdrawn"), str) else None,
        aliases=[a for a in record.get("aliases", []) if isinstance(a, str)] if isinstance(record.get("aliases"), list) else [],
        summary=record.get("summary") if isinstance(record.get("summary"), str) else None,
        details=record.get("details") if isinstance(record.get("details"), str) else None,
        source_path=record.get("source_path") if isinstance(record.get("source_path"), str) else None,
        record_sha256=record.get("record_sha256") if isinstance(record.get("record_sha256"), str) else None,
        withdrawn_path=bool(record.get("withdrawn_path")),
        origins=[o for o in record.get("origins", []) if isinstance(o, dict)] if isinstance(record.get("origins"), list) else [],
        references=[r for r in record.get("references", []) if isinstance(r, dict)] if isinstance(record.get("references"), list) else [],
    )


def _evaluate_record_for_version(record: dict[str, Any], package_name: str, package_version: str) -> tuple[str, str]:
    # Conservative by design: exact affected-version match only confirms.
    if str(record.get('ecosystem')) != 'npm':
        return 'inconclusive', 'ecosystem_mismatch'
    rec_name = record.get('package_name')
    if rec_name != package_name:
        return 'not_matched', 'package_name_mismatch'
    versions = [v for v in record.get('affected_versions', []) if isinstance(v, str)]
    has_ranges = bool(record.get('has_ranges'))
    name_and_version_evidence = package_version in versions
    if bool(record.get("withdrawn_path")) or (isinstance(record.get("withdrawn"), str) and record.get("withdrawn")):
        return 'inconclusive', 'withdrawn_record_not_confirmable'
    if name_and_version_evidence:
        return 'exact_version_match', 'exact_affected_version_match'
    if has_ranges:
        return 'inconclusive', 'ranges_present_without_safe_exact_version_confirmation'
    if versions:
        return 'inconclusive', 'name_match_but_version_evidence_inconclusive'
    return 'inconclusive', 'no_conclusive_version_evidence'



def enrich_dependencies_with_openssf(
    parse_result: Any,
    *,
    snapshot_path: str | None = None,
    snapshot_ref: str | None = None,
    cache_dir: str | None = ".dep-risk-cache/openssf",
    cache_mode: str = "read_write",
    offline: bool = False,
    refresh: bool = False,
    timeout_seconds: float = 30.0,
    max_retries: int = 2,
    backoff_seconds: float = 1.0,
    assessment_timestamp: str | None = None,
    retain_raw_snapshot: bool = True,
    client: OpenSSFClient | None = None,
) -> OpenSSFMaliciousEnrichmentResult:
    if not isinstance(offline, bool):
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_OFFLINE", "offline must be a boolean")
    if not isinstance(refresh, bool):
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_REFRESH", "refresh must be a boolean")
    ts = assessment_timestamp or _now_iso()
    cache_cfg = {
        "mode": cache_mode,
        "dir": cache_dir,
        "offline": offline,
        "refresh": refresh,
        "snapshot_path": snapshot_path,
        "snapshot_ref": snapshot_ref,
        "retain_raw_snapshot": retain_raw_snapshot,
    }
    if client is not None:
        cache_cfg = {
            "mode": client.cache_mode,
            "dir": str(client.cache_dir) if client.cache_dir is not None else None,
            "offline": client.offline,
            "refresh": refresh,
            "snapshot_path": snapshot_path,
            "snapshot_ref": snapshot_ref,
            "retain_raw_snapshot": client.retain_raw_snapshot,
        }
    source = {"provider": "openssf_malicious_packages", "repo": "https://github.com/ossf/malicious-packages"}

    if not _is_valid_parse_result(parse_result):
        return OpenSSFMaliciousEnrichmentResult(
            status="invalid_input",
            assessment_timestamp=ts,
            source=source,
            cache=cache_cfg,
            errors=[ErrorRecord(code="OSF_INPUT_INVALID", message="S4 requires a valid parsed DependencyParseResult")],
            counts={"total_records": 0, "eligible": 0, "not_checked": 0, "confirmed_malicious": 0, "not_found_in_snapshot": 0, "unknown": 0, "errors": 0},
        )

    records = list(_record_value(parse_result, "records", []))
    if client is None:
        client = OpenSSFClient(cache_dir=cache_dir, cache_mode=cache_mode, offline=offline, timeout_seconds=timeout_seconds, max_retries=max_retries, backoff_seconds=backoff_seconds, retain_raw_snapshot=retain_raw_snapshot)

    warnings: list[ErrorRecord] = []
    errors: list[ErrorRecord] = []
    try:
        index, snapshot_meta, load_warnings = client.load_snapshot(snapshot_path=snapshot_path, snapshot_ref=snapshot_ref, refresh=refresh)
        warnings.extend(load_warnings)
        schema_errors = validate_index_schema(
            index,
            source_location=snapshot_meta.source_location if snapshot_meta else None,
            snapshot_id=snapshot_meta.snapshot_id if snapshot_meta else None,
        )
        if schema_errors:
            errors.extend(schema_errors)
            dep_results = []
            for rec in records:
                data = _as_dict_record(rec)
                eligible = data.get("security_match_eligible") is True and isinstance(data.get("package_name"), str) and bool(str(data.get("package_name")).strip()) and isinstance(data.get("package_version"), str) and bool(str(data.get("package_version")).strip())
                if not eligible:
                    reason = _not_checked_reason(data)
                    dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=bool(data.get("security_match_eligible")), check_status="not_checked", overall_malicious_status="not_checked", not_checked_reason=reason, match_reason="not_checked", errors=[], warnings=[ErrorRecord(code="OSF_NOT_CHECKED", message=f"Dependency not checked by OpenSSF: {reason}", context={"package_path": data.get("package_path"), "reason": reason})], source_record=data))
                else:
                    dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=True, check_status="checked_with_errors", overall_malicious_status="error", not_checked_reason=None, match_reason="invalid_index_schema", errors=schema_errors, warnings=[], source_record=data))
            counts = {"total_records": len(dep_results), "eligible": sum(1 for r in dep_results if r.check_status != "not_checked"), "not_checked": sum(1 for r in dep_results if r.overall_malicious_status == "not_checked"), "confirmed_malicious": 0, "not_found_in_snapshot": 0, "unknown": 0, "errors": sum(1 for r in dep_results if r.overall_malicious_status == "error")}
            return OpenSSFMaliciousEnrichmentResult(status="completed_with_errors", assessment_timestamp=ts, source=source, snapshot=snapshot_meta.to_dict() if snapshot_meta else {}, cache=cache_cfg, dependency_results=dep_results, errors=errors, warnings=warnings, counts=counts)
    except OpenSSFClientError as exc:
        dep_results = []
        for rec in records:
            data = _as_dict_record(rec)
            eligible = data.get("security_match_eligible") is True and isinstance(data.get("package_name"), str) and bool(str(data.get("package_name")).strip()) and isinstance(data.get("package_version"), str) and bool(str(data.get("package_version")).strip())
            if not eligible:
                reason = _not_checked_reason(data)
                dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=bool(data.get("security_match_eligible")), check_status="not_checked", overall_malicious_status="not_checked", not_checked_reason=reason, match_reason="not_checked", errors=[], warnings=[ErrorRecord(code="OSF_NOT_CHECKED", message=f"Dependency not checked by OpenSSF: {reason}", context={"package_path": data.get("package_path"), "reason": reason})], source_record=data))
            else:
                match_reason = "invalid_index_schema" if exc.error_record.code.startswith("OSF_INDEX_") else "snapshot_unavailable"
                dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=True, check_status="checked_with_errors", overall_malicious_status="error", not_checked_reason=None, match_reason=match_reason, errors=[exc.error_record], warnings=[], source_record=data))
        counts = {"total_records": len(dep_results), "eligible": sum(1 for r in dep_results if r.check_status != "not_checked"), "not_checked": sum(1 for r in dep_results if r.overall_malicious_status == "not_checked"), "confirmed_malicious": 0, "not_found_in_snapshot": 0, "unknown": 0, "errors": sum(1 for r in dep_results if r.overall_malicious_status == "error")}
        snapshot_on_error = {k: exc.error_record.context[k] for k in ("snapshot_id", "source_location", "resolved_commit_sha", "source_kind") if k in exc.error_record.context}
        return OpenSSFMaliciousEnrichmentResult(status="completed_with_errors", assessment_timestamp=ts, source=source, snapshot=snapshot_on_error, cache=cache_cfg, dependency_results=dep_results, errors=[exc.error_record], warnings=warnings, counts=counts)

    index_errors: list[ErrorRecord] = []
    for e in index.get("errors", []) if isinstance(index.get("errors"), list) else []:
        if isinstance(e, dict):
            index_errors.append(ErrorRecord(code=str(e.get("code") or "OSF_INDEX_ERROR"), message=str(e.get("message") or "index error"), context=e.get("context") if isinstance(e.get("context"), dict) else {}, retryable=bool(e.get("retryable")), http_status=e.get("http_status"), source_url=e.get("source_url"), timestamp=e.get("timestamp")))
    errors.extend(index_errors)
    index_incomplete = bool(index_errors)
    index_incomplete_context = {
        "index_error_count": len(index_errors),
        "index_error_codes": sorted({e.code for e in index_errors}),
        "snapshot_id": snapshot_meta.snapshot_id if snapshot_meta else None,
        "source_location": snapshot_meta.source_location if snapshot_meta else None,
    }

    def _incomplete_no_match_error() -> ErrorRecord:
        return ErrorRecord(
            code="OSF_INDEX_INCOMPLETE",
            message="OpenSSF index contains processing errors; cannot conclude no malicious record",
            context=dict(index_incomplete_context),
        )
    for w in index.get("warnings", []) if isinstance(index.get("warnings"), list) else []:
        if isinstance(w, dict):
            warnings.append(ErrorRecord(code=str(w.get("code") or "OSF_INDEX_WARNING"), message=str(w.get("message") or "index warning"), context=w.get("context") if isinstance(w.get("context"), dict) else {}, retryable=bool(w.get("retryable")), http_status=w.get("http_status"), source_url=w.get("source_url"), timestamp=w.get("timestamp")))

    packages_index = index.get("packages") if isinstance(index.get("packages"), dict) else {}

    dep_results: list[DependencyMaliciousResult] = []
    for rec in records:
        data = _as_dict_record(rec)
        eligible = data.get("security_match_eligible") is True and isinstance(data.get("package_name"), str) and bool(str(data.get("package_name")).strip()) and isinstance(data.get("package_version"), str) and bool(str(data.get("package_version")).strip())
        if not eligible:
            reason = _not_checked_reason(data)
            dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=bool(data.get("security_match_eligible")), check_status="not_checked", overall_malicious_status="not_checked", not_checked_reason=reason, match_reason="not_checked", errors=[], warnings=[ErrorRecord(code="OSF_NOT_CHECKED", message=f"Dependency not checked by OpenSSF: {reason}", context={"package_path": data.get("package_path"), "reason": reason})], source_record=data))
            continue

        name = str(data["package_name"])
        version = str(data["package_version"])
        candidates_raw = packages_index.get(name)
        candidate_records = candidates_raw if isinstance(candidates_raw, list) else []
        if not isinstance(candidates_raw, list) and name in packages_index:
            dep_results.append(DependencyMaliciousResult(package_path=str(data.get("package_path", "")), package_name=name, package_version=version, security_match_eligible=True, check_status="checked_with_errors", overall_malicious_status="error", not_checked_reason=None, match_reason="invalid_index_entry", errors=[ErrorRecord(code="OSF_INVALID_INDEX", message="Index entry for package is not a list", context={"package_name": name})], warnings=[], source_record=data))
            continue

        matches: list[MaliciousMatchEvidence] = []
        candidates: list[MaliciousMatchEvidence] = []
        dep_warnings: list[ErrorRecord] = []
        dep_errors: list[ErrorRecord] = []
        saw_inconclusive = False
        saw_other_inconclusive = False
        saw_withdrawn = False
        saw_name_match = False
        saw_invalid_record = False
        saw_ecosystem_mismatch = False

        for item in candidate_records:
            if not isinstance(item, dict):
                dep_errors.append(ErrorRecord(code="OSF_INVALID_RECORD", message="Malformed record entry in index", context={"package_name": name}))
                saw_inconclusive = True
                saw_other_inconclusive = True
                saw_invalid_record = True
                continue
            if item.get("_invalid_record") is True:
                invalid_reason = str(item.get("_invalid_reason") or "OSF_INVALID_RECORD")
                withdrawn_path = bool(item.get("withdrawn_path"))
                dep_errors.append(ErrorRecord(code="OSF_INVALID_RECORD", message="Malformed OpenSSF record for package; cannot safely report no malicious record", context={"package_name": name, "source_path": item.get("source_path"), "invalid_reason": invalid_reason, "withdrawn_path": withdrawn_path}))
                saw_inconclusive = True
                saw_invalid_record = True
                if withdrawn_path:
                    saw_withdrawn = True
                if invalid_reason == "OSF_ECOSYSTEM_MISMATCH":
                    saw_ecosystem_mismatch = True
                else:
                    saw_other_inconclusive = True
                candidates.append(_record_to_evidence(item, version_match="inconclusive", match_reason="invalid_record"))
                continue
            vm, reason = _evaluate_record_for_version(item, name, version)
            ev = _record_to_evidence(item, version_match=vm, match_reason=reason)
            candidates.append(ev)
            if ev.ecosystem == "npm" and ev.package_name == name:
                saw_name_match = True
            if bool(item.get("withdrawn_path")) or (isinstance(item.get("withdrawn"), str) and item.get("withdrawn")):
                saw_withdrawn = True
            if vm == "exact_version_match":
                matches.append(ev)
            elif vm == "inconclusive":
                saw_inconclusive = True
                if reason == "ecosystem_mismatch":
                    saw_ecosystem_mismatch = True
                elif not (bool(item.get("withdrawn_path")) or (isinstance(item.get("withdrawn"), str) and item.get("withdrawn"))):
                    saw_other_inconclusive = True
                dep_warnings.append(ErrorRecord(code="OSF_INCONCLUSIVE_VERSION_MATCH", message="OpenSSF record matched package name but version evidence is inconclusive", context={"package_name": name, "package_version": version, "record_id": ev.record_id, "reason": reason}))

        if matches:
            overall_status = "confirmed_malicious"
            match_reason = "exact_affected_version_match"
            check_status = "checked_with_errors" if dep_errors else "checked"
        elif not candidate_records:
            if index_incomplete:
                overall_status = "unknown"
                match_reason = "dataset_processing_incomplete"
                check_status = "checked_with_errors"
                dep_errors.append(_incomplete_no_match_error())
            else:
                overall_status = "not_found_in_snapshot"
                match_reason = "no_matching_npm_record_in_snapshot"
                check_status = "checked_with_errors" if dep_errors else "checked"
        elif saw_inconclusive or saw_name_match or saw_withdrawn or dep_errors:
            overall_status = "unknown"
            if saw_withdrawn and not saw_other_inconclusive and not saw_invalid_record:
                match_reason = "withdrawn_record_not_confirmable"
            elif saw_ecosystem_mismatch and not saw_other_inconclusive:
                match_reason = "ecosystem_mismatch_inconclusive"
            elif saw_invalid_record or dep_errors:
                match_reason = "invalid_or_unreadable_record"
            elif saw_inconclusive:
                match_reason = "name_match_but_version_evidence_inconclusive"
            else:
                match_reason = "ambiguous_match_evidence"
            check_status = "checked_with_errors"
            if not candidates and candidate_records:
                dep_errors.append(ErrorRecord(code="OSF_INVALID_RECORD", message="All candidate records were invalid", context={"package_name": name}))
            if index_incomplete:
                dep_errors.append(_incomplete_no_match_error())
        else:
            if index_incomplete:
                overall_status = "unknown"
                match_reason = "dataset_processing_incomplete"
                check_status = "checked_with_errors"
                dep_errors.append(_incomplete_no_match_error())
            else:
                overall_status = "not_found_in_snapshot"
                match_reason = "records_exist_but_no_conclusive_match_for_version"
                check_status = "checked"

        dep_results.append(DependencyMaliciousResult(
            package_path=str(data.get("package_path", "")),
            package_name=name,
            package_version=version,
            security_match_eligible=True,
            check_status=check_status,
            overall_malicious_status=overall_status,
            not_checked_reason=None,
            match_reason=match_reason,
            matches=matches,
            candidate_records=candidates,
            errors=dep_errors,
            warnings=dep_warnings,
            source_record=data,
        ))

    counts = {"total_records": len(dep_results), "eligible": sum(1 for r in dep_results if r.check_status != "not_checked"), "not_checked": sum(1 for r in dep_results if r.overall_malicious_status == "not_checked"), "confirmed_malicious": sum(1 for r in dep_results if r.overall_malicious_status == "confirmed_malicious"), "not_found_in_snapshot": sum(1 for r in dep_results if r.overall_malicious_status == "not_found_in_snapshot"), "unknown": sum(1 for r in dep_results if r.overall_malicious_status == "unknown"), "errors": sum(1 for r in dep_results if r.overall_malicious_status == "error")}
    status = "completed_with_errors" if (errors or any(r.check_status == "checked_with_errors" for r in dep_results)) else "completed"
    return OpenSSFMaliciousEnrichmentResult(
        status=status,
        assessment_timestamp=ts,
        source=source,
        snapshot=snapshot_meta.to_dict(),
        cache=cache_cfg,
        dependency_results=dep_results,
        errors=errors,
        warnings=warnings,
        counts=counts,
    )
