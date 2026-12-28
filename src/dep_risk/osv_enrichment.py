"""OSV vulnerability intelligence enrichment (S3).

Consumes S2 DependencyParseResult, queries OSV for eligible npm dependencies,
and returns structured evidence. No OpenSSF, no scoring, no package execution.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any

from .osv_client import OSVClient, OSVClientError, canonical_json, utc_now_iso, validate_client_config
from .osv_models import (
    AffectedVersionAssessment,
    DependencyOSVResult,
    ErrorRecord,
    OSVEnrichmentResult,
    OSVQuery,
    OSVQueryResult,
    VulnerabilityEvidence,
    VulnIDRef,
)


def _now_iso() -> str:
    return utc_now_iso()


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
    if status == "parsed":
        return True
    is_valid = _record_value(parse_result, "is_valid")
    return is_valid is True


def _not_checked_reason(record: dict[str, Any]) -> str:
    if record.get("is_local_link") is True:
        return "local_link_not_eligible_for_external_version_matching"
    if record.get("is_peer") is True and not record.get("is_installed", False):
        return "uninstalled_peer_not_installed_dependency"
    version = record.get("package_version")
    name = record.get("package_name")
    if not isinstance(name, str) or not name.strip():
        return "missing_or_unresolved_package_name"
    if not isinstance(version, str) or not version.strip():
        return "missing_or_invalid_version"
    if record.get("security_match_eligible") is not True:
        return "record_not_security_match_eligible"
    return "not_eligible_for_osv_query"


def build_osv_queries(records: list[Any]) -> list[OSVQuery]:
    queries: list[OSVQuery] = []
    index_by_key: dict[str, int] = {}
    for idx, rec in enumerate(records):
        data = _as_dict_record(rec)
        if data.get("security_match_eligible") is not True:
            continue
        name = data.get("package_name")
        version = data.get("package_version")
        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            continue
        query_key = f"npm|{name}|{version}"
        if query_key in index_by_key:
            q = queries[index_by_key[query_key]]
            q.source_record_indexes.append(idx)
            q.source_package_paths.append(str(data.get("package_path", "")))
            continue
        index_by_key[query_key] = len(queries)
        queries.append(
            OSVQuery(
                ecosystem="npm",
                package_name=name,
                package_version=version,
                query_key=query_key,
                source_record_indexes=[idx],
                source_package_paths=[str(data.get("package_path", ""))],
            )
        )
    return queries


def _dedupe_warnings(warnings: list[ErrorRecord]) -> list[ErrorRecord]:
    seen: set[tuple[str, str, str]] = set()
    result: list[ErrorRecord] = []
    for warning in warnings:
        key = (warning.code, warning.message, canonical_json(_jsonable(warning.context)))
        if key in seen:
            continue
        seen.add(key)
        result.append(warning)
    return result


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


def _merge_source(source_values: list[str]) -> str:
    vals = [s for s in source_values if s]
    if not vals:
        return "none"
    uniq = sorted(set(vals))
    if len(uniq) == 1:
        return uniq[0]
    if "live_api" in uniq and "cache" in uniq:
        return "mixed"
    return uniq[0]


def _extract_vuln_refs(result_obj: Any, page_index: int) -> tuple[list[VulnIDRef], list[str], bool, bool, str | None]:
    """Return (refs, ids, raw_result_present, raw_vulns_present, next_page_token)."""
    if not isinstance(result_obj, dict):
        return [], [], False, False, None
    if result_obj == {}:
        return [], [], True, True, None
    raw_vulns_present = "vulns" in result_obj
    vulns = result_obj.get("vulns")
    next_page_token = result_obj.get("next_page_token")
    if next_page_token is not None and not isinstance(next_page_token, str):
        next_page_token = str(next_page_token)
    if not raw_vulns_present:
        return [], [], True, False, next_page_token
    if vulns is None:
        return [], [], True, False, next_page_token
    if not isinstance(vulns, list):
        return [], [], True, False, next_page_token
    refs: list[VulnIDRef] = []
    ids: list[str] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        vid = item.get("id")
        if not isinstance(vid, str) or not vid:
            continue
        modified = item.get("modified") if isinstance(item.get("modified"), str) else None
        refs.append(VulnIDRef(vuln_id=vid, modified=modified, page_index=page_index))
        ids.append(vid)
    return refs, ids, True, True, next_page_token



def _query_results_for_batch(client: OSVClient, query_items: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        response, meta, cache_info = client.querybatch(query_items)
        return {"ok": True, "response": response, "meta": meta, "cache_info": cache_info}
    except OSVClientError as exc:
        return {"ok": False, "error": exc.error_record}


def _collect_query_results(client: OSVClient, queries: list[OSVQuery], *, batch_size: int, max_pages_per_query: int) -> tuple[dict[str, OSVQueryResult], list[dict[str, Any]], list[ErrorRecord], list[ErrorRecord]]:
    results: dict[str, OSVQueryResult] = {}
    cache_index: list[dict[str, Any]] = []
    errors: list[ErrorRecord] = []
    warnings: list[ErrorRecord] = []

    state: dict[str, dict[str, Any]] = {}
    for q in queries:
        state[q.query_key] = {
            "query": q,
            "pages_fetched": 0,
            "pages_succeeded": 0,
            "malformed_entries": 0,
            "vuln_refs": [],
            "vuln_ids_by_page": [],
            "next_page_token": None,
            "tokens_seen": [],
            "pagination_complete": True,
            "pagination_truncated": False,
            "stale_used": False,
            "stale_reasons": [],
            "query_status": "success",
            "error": None,
            "sources": [],
            "retrieved_first": None,
            "retrieved_last": None,
            "done": False,
        }

    def mark_batch_failure(batch_queries: list[tuple[OSVQuery, str | None]], err: ErrorRecord) -> None:
        for q, _token in batch_queries:
            st = state[q.query_key]
            if st["vuln_refs"]:
                st["pagination_complete"] = False
                st["error"] = st["error"] or err
                st["query_status"] = "success"
                warnings.append(ErrorRecord(code="OSV_PAGINATION_INCOMPLETE", message=f"Pagination/follow-up failed after positive evidence for {q.query_key}", context={"query_key": q.query_key, "cause": err.code}, retryable=err.retryable, http_status=err.http_status, source_url=err.source_url, timestamp=err.timestamp))
            elif st["pages_succeeded"] > 0:
                st["pagination_complete"] = False
                st["error"] = st["error"] or err
                st["query_status"] = "success"
                warnings.append(ErrorRecord(code="OSV_PAGINATION_INCOMPLETE", message=f"Pagination/follow-up failed after a successful empty page for {q.query_key}; absence of vulnerabilities is not established", context={"query_key": q.query_key, "cause": err.code}, retryable=err.retryable, http_status=err.http_status, source_url=err.source_url, timestamp=err.timestamp))
            else:
                st["query_status"] = "offline_cache_miss" if err.code == "OSV_OFFLINE_CACHE_MISS" else "error"
                st["pagination_complete"] = False
                st["error"] = err
                errors.append(err)
            st["done"] = True
            st["next_page_token"] = None

    def process_batch(batch_queries: list[tuple[OSVQuery, str | None]]) -> None:
        items = [q.to_osv_payload(page_token=token) for q, token in batch_queries]
        batch = _query_results_for_batch(client, items)
        if not batch["ok"]:
            err = batch["error"]
            # Safe handling for 413/payload too large: split batch instead of identical retry.
            if err.code == "OSV_PAYLOAD_TOO_LARGE" and len(batch_queries) > 1:
                mid = len(batch_queries) // 2
                process_batch(batch_queries[:mid])
                process_batch(batch_queries[mid:])
                return
            mark_batch_failure(batch_queries, err)
            return

        response = batch["response"]
        meta = batch["meta"]
        cache_info = batch["cache_info"]
        cache_index.append({
            "kind": "querybatch",
            "query_keys": [q.query_key for q, _ in batch_queries],
            "page_tokens": [token for _, token in batch_queries],
            "source": "cache" if cache_info.get("cache_hit") else "live_api",
            "retrieved_at": meta.get("retrieved_at"),
            "response_hash": meta.get("response_hash"),
            "cache_path": cache_info.get("cache_path"),
            "cache_hit": bool(cache_info.get("cache_hit")),
            "cache_stale": bool(cache_info.get("cache_stale")),
            "stale_used": bool(cache_info.get("stale_used")),
            "stale_reason": cache_info.get("stale_reason"),
            "raw_response_retained": cache_info.get("raw_response_retained"),
        })

        if cache_info.get("stale_used"):
            stale_reason = cache_info.get("stale_reason") or "unknown"
            for q, _token in batch_queries:
                st = state[q.query_key]
                st["stale_used"] = True
                if stale_reason not in st["stale_reasons"]:
                    st["stale_reasons"].append(stale_reason)
                warnings.append(ErrorRecord(code="OSV_STALE_CACHE_USED", message=f"Stale cached OSV querybatch response used for {q.query_key}", context={"query_key": q.query_key, "stale_reason": stale_reason, "cache_path": cache_info.get("cache_path")}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))

        results_list = response.get("results")
        if not isinstance(results_list, list):
            err = ErrorRecord(code="OSV_INVALID_RESPONSE", message="OSV querybatch response missing 'results' list", context={"type": type(results_list).__name__}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at"))
            mark_batch_failure(batch_queries, err)
            return
        if len(results_list) != len(batch_queries):
            err = ErrorRecord(code="OSV_RESPONSE_LENGTH_MISMATCH", message="OSV querybatch response count does not match request count", context={"expected": len(batch_queries), "actual": len(results_list)}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at"))
            mark_batch_failure(batch_queries, err)
            return

        for (q, _token), result_obj in zip(batch_queries, results_list):
            st = state[q.query_key]
            page_index = st["pages_fetched"]
            refs, ids, raw_present, vulns_present, next_page_token = _extract_vuln_refs(result_obj, page_index)
            source = "cache" if cache_info.get("cache_hit") else "live_api"
            st["sources"].append(source)
            st["retrieved_first"] = st["retrieved_first"] or meta.get("retrieved_at")
            st["retrieved_last"] = meta.get("retrieved_at")
            st["pages_fetched"] += 1
            st["pages_succeeded"] += 1
            st["vuln_refs"].extend(refs)
            st["vuln_ids_by_page"].append(ids)

            if not raw_present or not vulns_present or not isinstance(result_obj, dict):
                err = ErrorRecord(code="OSV_INVALID_RESPONSE", message="OSV query result missing/invalid 'vulns' field", context={"query_key": q.query_key, "page_index": page_index}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at"))
                if st["vuln_refs"]:
                    st["pagination_complete"] = False
                    st["error"] = st["error"] or err
                    st["query_status"] = "success"
                    warnings.append(ErrorRecord(code="OSV_PAGINATION_INCOMPLETE", message=f"Schema anomaly after positive evidence for {q.query_key}", context={"query_key": q.query_key}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))
                else:
                    st["query_status"] = "error"
                    st["pagination_complete"] = False
                    st["error"] = err
                    errors.append(err)
                st["done"] = True
                st["next_page_token"] = None
                continue

            vulns = result_obj.get("vulns")
            if isinstance(vulns, list):
                bad = sum(1 for item in vulns if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item.get("id"))
                if bad:
                    st["malformed_entries"] += bad
                    warnings.append(ErrorRecord(code="OSV_MALFORMED_VULN_ENTRY", message="Malformed vulnerability entries ignored in OSV query result", context={"query_key": q.query_key, "page_index": page_index, "ignored_count": bad}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))

            if next_page_token:
                if next_page_token in st["tokens_seen"]:
                    st["pagination_complete"] = False
                    st["pagination_truncated"] = True
                    st["done"] = True
                    st["next_page_token"] = None
                    warnings.append(ErrorRecord(code="OSV_PAGINATION_LOOP", message="Repeated next_page_token detected; pagination stopped", context={"query_key": q.query_key, "page_index": page_index}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))
                    continue
                st["tokens_seen"].append(next_page_token)
                st["next_page_token"] = next_page_token
                if st["pages_fetched"] >= max_pages_per_query:
                    st["pagination_complete"] = False
                    st["pagination_truncated"] = True
                    st["done"] = True
                    st["next_page_token"] = None
                    warnings.append(ErrorRecord(code="OSV_PAGINATION_CAP_REACHED", message="Pagination cap reached before completion", context={"query_key": q.query_key, "max_pages_per_query": max_pages_per_query}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))
                else:
                    st["done"] = False
            else:
                st["next_page_token"] = None
                st["pagination_complete"] = True
                st["done"] = True

    for i in range(0, len(queries), max(batch_size, 1)):
        process_batch([(q, None) for q in queries[i:i + batch_size]])

    safety_rounds = 0
    while True:
        pending = [state[q.query_key]["query"] for q in queries if (not state[q.query_key]["done"]) and state[q.query_key].get("next_page_token")]
        if not pending:
            break
        safety_rounds += 1
        if safety_rounds > max_pages_per_query + 5:
            for q in pending:
                st = state[q.query_key]
                st["pagination_complete"] = False
                st["pagination_truncated"] = True
                st["done"] = True
                st["next_page_token"] = None
                warnings.append(ErrorRecord(code="OSV_PAGINATION_LOOP", message="Pagination safety round cap reached", context={"query_key": q.query_key}, retryable=False))
            break
        for i in range(0, len(pending), max(batch_size, 1)):
            batch = []
            for q in pending[i:i + batch_size]:
                st = state[q.query_key]
                token = st.get("next_page_token")
                if token:
                    batch.append((q, token))
            if batch:
                process_batch(batch)

    for q in queries:
        st = state[q.query_key]
        refs = st["vuln_refs"]
        seen: set[str] = set()
        vuln_ids: list[str] = []
        dedup_refs: list[VulnIDRef] = []
        for ref in refs:
            if ref.vuln_id in seen:
                continue
            seen.add(ref.vuln_id)
            vuln_ids.append(ref.vuln_id)
            dedup_refs.append(ref)
        source = _merge_source(st["sources"])
        query_status = st["query_status"]
        if st["malformed_entries"] > 0 and not vuln_ids:
            st["pagination_complete"] = False
        if st["pages_succeeded"] == 0 and st["error"] is None:
            err = ErrorRecord(code="OSV_NO_RESPONSE", message="No OSV response was retrieved for eligible query", context={"query_key": q.query_key}, retryable=False)
            query_status = "error"
            st["error"] = err
            errors.append(err)
        results[q.query_key] = OSVQueryResult(
            query_key=q.query_key,
            query_status=query_status,
            vuln_ids=vuln_ids,
            vuln_refs=dedup_refs,
            vuln_ids_by_page=st["vuln_ids_by_page"],
            pages_fetched=st["pages_fetched"],
            next_page_tokens_seen=st["tokens_seen"],
            pagination_complete=bool(st["pagination_complete"]),
            pagination_truncated=bool(st["pagination_truncated"]),
            stale_used=bool(st["stale_used"]),
            stale_reasons=list(st["stale_reasons"]),
            error=st["error"],
            source=source,  # type: ignore[arg-type]
            retrieved_at_first=st["retrieved_first"],
            retrieved_at_last=st["retrieved_last"],
        )

    return results, cache_index, errors, warnings


def _detail_evidence(vuln_ref: VulnIDRef, detail: dict[str, Any] | None, *, source: str, retrieved_at: str | None, detail_status: str, detail_error: ErrorRecord | None, detail_stale_reason: str | None = None) -> VulnerabilityEvidence:
    d = detail if isinstance(detail, dict) else {}
    aliases = [a for a in d.get("aliases", []) if isinstance(a, str)] if isinstance(d.get("aliases"), list) else []
    severity = [s for s in d.get("severity", []) if isinstance(s, dict)] if isinstance(d.get("severity"), list) else []
    affected = [a for a in d.get("affected", []) if isinstance(a, dict)] if isinstance(d.get("affected"), list) else []
    references = [r for r in d.get("references", []) if isinstance(r, dict)] if isinstance(d.get("references"), list) else []
    dbs = d.get("database_specific") if isinstance(d.get("database_specific"), dict) else None
    ecs = d.get("ecosystem_specific") if isinstance(d.get("ecosystem_specific"), dict) else None
    return VulnerabilityEvidence(
        vuln_id=vuln_ref.vuln_id,
        aliases=aliases,
        summary=d.get("summary") if isinstance(d.get("summary"), str) else None,
        details=d.get("details") if isinstance(d.get("details"), str) else None,
        severity=severity,
        affected=affected,
        references=references,
        published=d.get("published") if isinstance(d.get("published"), str) else None,
        modified=d.get("modified") if isinstance(d.get("modified"), str) else None,
        querybatch_modified=vuln_ref.modified,
        withdrawn=d.get("withdrawn") if isinstance(d.get("withdrawn"), str) else None,
        database_specific=dbs,
        ecosystem_specific=ecs,
        schema_version=d.get("schema_version") if isinstance(d.get("schema_version"), str) else None,
        source=source,
        retrieved_at=retrieved_at,
        detail_status=detail_status,  # type: ignore[arg-type]
        detail_error=detail_error,
        detail_stale_reason=detail_stale_reason,
    )


def _assess_vuln(query: OSVQuery, evidence: VulnerabilityEvidence) -> AffectedVersionAssessment:
    detail_consistent: bool | None = None
    reason = "osv_reported_match_for_supplied_version"
    if evidence.detail_status in {"fetched", "cache_hit", "stale_cache_refreshed", "stale_cache_hit"}:
        npm_matches: list[str] = []
        for aff in evidence.affected:
            pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
            eco = pkg.get("ecosystem")
            name = pkg.get("name")
            if eco == "npm" and isinstance(name, str):
                npm_matches.append(name)
        if not evidence.affected:
            detail_consistent = False
            reason = "osv_reported_match_but_detail_missing_affected_entries"
        elif not npm_matches:
            detail_consistent = False
            reason = "osv_reported_match_but_detail_has_no_npm_entries"
        else:
            detail_consistent = any(name == query.package_name for name in npm_matches)
            if detail_consistent is False:
                reason = "osv_reported_match_for_supplied_version_but_detail_package_mismatch"
    elif evidence.detail_status in {"error", "offline_cache_miss"}:
        detail_consistent = None
        reason = "osv_reported_match_for_supplied_version_detail_unavailable"
    return AffectedVersionAssessment(
        vuln_id=evidence.vuln_id,
        affected_status="affected",
        reason=reason,
        matched_ecosystem="npm",
        matched_package_name=query.package_name,
        match_method="osv_query_version_match",
        detail_consistent=detail_consistent,
    )


def _overall_status(query_result: OSVQueryResult | None, *, not_checked: bool, has_positive_ids: bool, stale_used: bool = False) -> tuple[str, str, bool | None]:
    if not_checked:
        return "not_checked", "not_checked", None
    assert query_result is not None
    if has_positive_ids:
        clean = query_result.pagination_complete and query_result.error is None and not stale_used
        return "affected", ("checked" if clean else "checked_with_errors"), query_result.pagination_complete
    if query_result.query_status == "offline_cache_miss":
        return "error", "checked_with_errors", query_result.pagination_complete
    if query_result.query_status == "error":
        return "error", "checked_with_errors", query_result.pagination_complete
    if stale_used:
        return "unknown", "checked_with_errors", query_result.pagination_complete
    if query_result.pagination_complete:
        return "no_known_vulnerabilities", "checked", True
    return "unknown", "checked_with_errors", False


def enrich_dependencies_with_osv(
    parse_result: Any,
    *,
    cache_dir: str | None = ".dep-risk-cache/osv",
    cache_mode: str = "read_write",
    cache_ttl_seconds: int | None = 86400,
    freshness_policy: str = "use_cache_within_ttl",
    offline: bool = False,
    timeout_seconds: float = 10.0,
    max_retries: int = 2,
    backoff_seconds: float = 1.0,
    batch_size: int = 100,
    max_pages_per_query: int = 10,
    max_vuln_details: int | None = None,
    api_base_url: str = "https://api.osv.dev",
    assessment_timestamp: str | None = None,
    retain_raw_responses: bool = True,
    client: OSVClient | None = None,
) -> OSVEnrichmentResult:
    """Enrich parsed dependencies with OSV vulnerability evidence.

    Preserves every S2 record in original order. Only security_match_eligible
    records with usable name/version are queried. No scoring/OpenSSF/execution.
    """
    validate_client_config(
        cache_mode=cache_mode,
        freshness_policy=freshness_policy,
        max_retries=max_retries,
        cache_ttl_seconds=cache_ttl_seconds,
        backoff_seconds=backoff_seconds,
        timeout_seconds=timeout_seconds,
        batch_size=batch_size,
        max_pages_per_query=max_pages_per_query,
        max_vuln_details=max_vuln_details,
    )
    ts = assessment_timestamp or _now_iso()
    cache_cfg = {
        "mode": cache_mode,
        "dir": str(cache_dir) if cache_dir is not None else None,
        "ttl_seconds": cache_ttl_seconds,
        "freshness_policy": freshness_policy,
        "offline": offline,
        "retain_raw_responses": retain_raw_responses,
    }

    if not _is_valid_parse_result(parse_result):
        return OSVEnrichmentResult(
            status="invalid_input",
            assessment_timestamp=ts,
            osv_api_base_url=api_base_url.rstrip("/"),
            cache=cache_cfg,
            dependency_results=[],
            errors=[ErrorRecord(code="OSV_INPUT_INVALID", message="S3 requires a valid parsed DependencyParseResult")],
            warnings=[],
            counts={"total_records": 0, "eligible": 0, "not_checked": 0, "affected": 0, "no_known_vulnerabilities": 0, "unknown": 0, "errors": 0},
        )

    records = list(_record_value(parse_result, "records", []) or [])
    if client is None:
        client = OSVClient(api_base_url=api_base_url, timeout_seconds=timeout_seconds, max_retries=max_retries, backoff_seconds=backoff_seconds, cache_dir=cache_dir, cache_mode=cache_mode, cache_ttl_seconds=cache_ttl_seconds, freshness_policy=freshness_policy, offline=offline, retain_raw_responses=retain_raw_responses)

    queries = build_osv_queries(records)
    query_results, query_cache_index, query_errors, query_warnings = _collect_query_results(client, queries, batch_size=batch_size, max_pages_per_query=max_pages_per_query)

    vuln_refs_by_id: dict[str, VulnIDRef] = {}
    modified_values_by_id: dict[str, set[str]] = {}
    query_keys_by_id: dict[str, list[str]] = {}
    for qr in query_results.values():
        for ref in qr.vuln_refs:
            modified_values_by_id.setdefault(ref.vuln_id, set())
            if ref.modified:
                modified_values_by_id[ref.vuln_id].add(ref.modified)
            keys = query_keys_by_id.setdefault(ref.vuln_id, [])
            if qr.query_key not in keys:
                keys.append(qr.query_key)
            existing = vuln_refs_by_id.get(ref.vuln_id)
            if existing is None or (ref.modified and (not existing.modified or ref.modified > existing.modified)):
                vuln_refs_by_id[ref.vuln_id] = ref
    modified_conflicts = {vid: sorted(vals) for vid, vals in modified_values_by_id.items() if len(vals) > 1}
    detail_cache_index: list[dict[str, Any]] = []
    detail_errors: list[ErrorRecord] = []
    detail_warnings: list[ErrorRecord] = []
    for vid, vals in modified_conflicts.items():
        detail_warnings.append(ErrorRecord(code="OSV_MODIFIED_CONFLICT", message="Conflicting OSV querybatch modified timestamps for vulnerability ID", context={"vuln_id": vid, "modified_values": vals, "query_keys": query_keys_by_id.get(vid, [])}, retryable=False))
    details_by_id: dict[str, dict[str, Any] | None] = {}
    detail_meta_by_id: dict[str, dict[str, Any]] = {}

    detail_items = list(vuln_refs_by_id.items())
    if max_vuln_details is not None:
        detail_items = detail_items[:max_vuln_details]
    skipped_detail_ids = [vid for vid, _ in list(vuln_refs_by_id.items())[len(detail_items):]]
    detail_limit = {
        "max_vuln_details": max_vuln_details,
        "unique_vuln_ids": len(vuln_refs_by_id),
        "detail_requests_attempted": len(detail_items),
        "detail_requests_skipped": len(skipped_detail_ids),
        "truncated": len(skipped_detail_ids) > 0,
    }
    for vuln_id in skipped_detail_ids:
        detail_meta_by_id[vuln_id] = {
            "source": "none",
            "retrieved_at": None,
            "error": None,
            "status": "not_requested",
            "stale_used": False,
            "stale_reason": None,
            "skipped_due_to_limit": True,
        }
        detail_warnings.append(ErrorRecord(code="OSV_DETAIL_LIMIT_REACHED", message="OSV vulnerability detail request skipped due to max_vuln_details limit", context={"vuln_id": vuln_id, "max_vuln_details": max_vuln_details}, retryable=False))
    for vuln_id, ref in detail_items:
        try:
            detail, meta, cache_info = client.get_vuln(vuln_id, expected_modified=ref.modified)
            details_by_id[vuln_id] = detail
            stale_used = bool(cache_info.get("stale_used"))
            stale_reason = cache_info.get("stale_reason")
            detail_status = "stale_cache_hit" if stale_used else ("cache_hit" if cache_info.get("cache_hit") else "fetched")
            detail_meta_by_id[vuln_id] = {"source": "cache" if cache_info.get("cache_hit") else "live_api", "retrieved_at": meta.get("retrieved_at"), "error": None, "status": detail_status, "stale_used": stale_used, "stale_reason": stale_reason, "raw_response_retained": cache_info.get("raw_response_retained")}
            detail_cache_index.append({"vuln_id": vuln_id, "querybatch_modified": ref.modified, "querybatch_modified_values": sorted(modified_values_by_id.get(vuln_id, set())), "modified_conflict": vuln_id in modified_conflicts, "cached_detail_modified": cache_info.get("cached_detail_modified") or detail.get("modified"), "source": "cache" if cache_info.get("cache_hit") else "live_api", "retrieved_at": meta.get("retrieved_at"), "response_hash": meta.get("response_hash") or cache_info.get("response_hash"), "cache_path": cache_info.get("cache_path"), "cache_hit": bool(cache_info.get("cache_hit")), "cache_stale": bool(cache_info.get("cache_stale")), "stale_used": stale_used, "stale_reason": stale_reason, "raw_response_retained": cache_info.get("raw_response_retained")})
            if stale_used:
                detail_warnings.append(ErrorRecord(code="OSV_STALE_CACHE_USED", message=f"Stale cached OSV detail used for {vuln_id}", context={"vuln_id": vuln_id, "stale_reason": stale_reason, "cache_path": cache_info.get("cache_path")}, retryable=False, source_url=meta.get("source_url"), timestamp=meta.get("retrieved_at")))
        except OSVClientError as exc:
            err = exc.error_record
            details_by_id[vuln_id] = None
            status = "offline_cache_miss" if err.code == "OSV_OFFLINE_CACHE_MISS" else "error"
            detail_meta_by_id[vuln_id] = {"source": "none", "retrieved_at": err.timestamp, "error": err, "status": status, "stale_used": False, "stale_reason": None}
            detail_errors.append(err)
            detail_cache_index.append({"vuln_id": vuln_id, "querybatch_modified": ref.modified, "querybatch_modified_values": sorted(modified_values_by_id.get(vuln_id, set())), "modified_conflict": vuln_id in modified_conflicts, "source": "none", "retrieved_at": err.timestamp, "response_hash": None, "error_code": err.code})

    dep_results: list[DependencyOSVResult] = []
    for idx, rec in enumerate(records):
        data = _as_dict_record(rec)
        eligible = data.get("security_match_eligible") is True and isinstance(data.get("package_name"), str) and bool(str(data.get("package_name")).strip()) and isinstance(data.get("package_version"), str) and bool(str(data.get("package_version")).strip())
        if not eligible:
            reason = _not_checked_reason(data)
            dep_results.append(DependencyOSVResult(
                package_path=str(data.get("package_path", "")),
                package_name=data.get("package_name"),
                package_version=data.get("package_version"),
                security_match_eligible=bool(data.get("security_match_eligible")),
                check_status="not_checked",
                query_status="not_checked",
                not_checked_reason=reason,
                pagination_complete=None,
                vulnerabilities=[],
                affected_assessments=[],
                overall_vulnerability_status="not_checked",
                errors=[],
                warnings=[ErrorRecord(code="OSV_NOT_CHECKED", message=f"Dependency not checked by OSV: {reason}", context={"package_path": data.get("package_path"), "reason": reason})],
                source_record=data,
            ))
            continue

        qkey = f"npm|{data['package_name']}|{data['package_version']}"
        qres = query_results.get(qkey)
        query = OSVQuery(ecosystem="npm", package_name=data["package_name"], package_version=data["package_version"], query_key=qkey, source_record_indexes=[idx], source_package_paths=[str(data.get("package_path", ""))])
        if qres is None:
            err = ErrorRecord(code="OSV_INTERNAL_ERROR", message="Missing query result for eligible dependency", context={"query_key": qkey})
            dep_results.append(DependencyOSVResult(package_path=str(data.get("package_path", "")), package_name=data.get("package_name"), package_version=data.get("package_version"), security_match_eligible=True, check_status="checked_with_errors", query_status="error", not_checked_reason=None, pagination_complete=False, vulnerabilities=[], affected_assessments=[], overall_vulnerability_status="error", errors=[err], warnings=[], source_record=data))
            continue

        vuln_evidence: list[VulnerabilityEvidence] = []
        assessments: list[AffectedVersionAssessment] = []
        dep_errors: list[ErrorRecord] = []
        dep_warnings: list[ErrorRecord] = []
        dep_stale_reasons = list(qres.stale_reasons)
        if qres.error:
            dep_errors.append(qres.error)

        for ref in qres.vuln_refs:
            meta = detail_meta_by_id.get(ref.vuln_id, {"source": "none", "retrieved_at": None, "error": ErrorRecord(code="OSV_DETAIL_MISSING", message="No detail result recorded"), "status": "error", "stale_used": False, "stale_reason": None})
            detail = details_by_id.get(ref.vuln_id)
            detail_error = meta.get("error")
            detail_stale_reason = meta.get("stale_reason")
            if meta.get("stale_used") and detail_stale_reason and detail_stale_reason not in dep_stale_reasons:
                dep_stale_reasons.append(detail_stale_reason)
            ev = _detail_evidence(ref, detail, source=meta.get("source", "none"), retrieved_at=meta.get("retrieved_at"), detail_status=meta.get("status", "error"), detail_error=detail_error, detail_stale_reason=detail_stale_reason)
            vuln_evidence.append(ev)
            assessment = _assess_vuln(query, ev)
            assessments.append(assessment)
            if assessment.detail_consistent is False:
                dep_warnings.append(ErrorRecord(code="OSV_DETAIL_INCONSISTENT", message="OSV detail data is inconsistent with queried npm package; positive query match preserved", context={"vuln_id": ref.vuln_id, "query_key": qkey, "reason": assessment.reason}))
            if detail_error is not None:
                dep_warnings.append(ErrorRecord(code="OSV_DETAIL_UNAVAILABLE", message="Vulnerability detail could not be fetched; positive query match preserved", context={"vuln_id": ref.vuln_id, "detail_error": detail_error.code}))

        dep_stale = bool(qres.stale_used or any(detail_meta_by_id.get(ref.vuln_id, {}).get("stale_used") for ref in qres.vuln_refs))
        overall, check_status, pagination_complete = _overall_status(qres, not_checked=False, has_positive_ids=len(qres.vuln_ids) > 0, stale_used=dep_stale)
        if dep_stale:
            dep_warnings.append(ErrorRecord(code="OSV_STALE_CACHE_USED", message="Stale cached OSV evidence used; assessment is not freshly verified", context={"query_key": qkey, "stale_reasons": dep_stale_reasons}))
        if len(qres.vuln_ids) > 0 and not qres.pagination_complete:
            dep_warnings.append(ErrorRecord(code="OSV_PAGINATION_INCOMPLETE", message="Pagination incomplete; positive evidence preserved", context={"query_key": qkey}))
        if len(qres.vuln_ids) == 0 and qres.query_status == "success" and not qres.pagination_complete:
            dep_warnings.append(ErrorRecord(code="OSV_PAGINATION_INCOMPLETE", message="Pagination incomplete and no vulnerability IDs returned; status remains unknown", context={"query_key": qkey}))

        dep_results.append(DependencyOSVResult(
            package_path=str(data.get("package_path", "")),
            package_name=data.get("package_name"),
            package_version=data.get("package_version"),
            security_match_eligible=True,
            check_status=check_status,  # type: ignore[arg-type]
            query_status=qres.query_status,
            not_checked_reason=None,
            pagination_complete=pagination_complete,
            vulnerabilities=vuln_evidence,
            affected_assessments=assessments,
            overall_vulnerability_status=overall,  # type: ignore[arg-type]
            stale_used=dep_stale,
            stale_reasons=dep_stale_reasons,
            errors=dep_errors,
            warnings=dep_warnings,
            source_record=data,
        ))

    all_errors = [*query_errors, *detail_errors]
    dep_warnings_all: list[ErrorRecord] = []
    for dep in dep_results:
        dep_warnings_all.extend(dep.warnings)
    specific_stale_reported = any(w.code == "OSV_STALE_CACHE_USED" for w in [*query_warnings, *detail_warnings])
    merged_warnings = [*query_warnings, *detail_warnings]
    for warning in dep_warnings_all:
        if warning.code == "OSV_STALE_CACHE_USED" and specific_stale_reported:
            continue
        merged_warnings.append(warning)
    all_warnings = _dedupe_warnings(merged_warnings)
    counts = {
        "total_records": len(dep_results),
        "eligible": sum(1 for r in dep_results if r.check_status != "not_checked"),
        "s2_security_match_eligible": sum(1 for r in dep_results if r.security_match_eligible),
        "not_checked": sum(1 for r in dep_results if r.overall_vulnerability_status == "not_checked"),
        "affected": sum(1 for r in dep_results if r.overall_vulnerability_status == "affected"),
        "no_known_vulnerabilities": sum(1 for r in dep_results if r.overall_vulnerability_status == "no_known_vulnerabilities"),
        "unknown": sum(1 for r in dep_results if r.overall_vulnerability_status == "unknown"),
        "errors": sum(1 for r in dep_results if r.overall_vulnerability_status == "error"),
        "stale_cache_used": sum(1 for r in dep_results if r.stale_used),
        "detail_requested": len(detail_items),
        "detail_skipped": len(skipped_detail_ids),
    }
    status = "completed_with_errors" if (all_errors or any(r.check_status == "checked_with_errors" for r in dep_results) or any(w.code == "OSV_STALE_CACHE_USED" for w in all_warnings)) else "completed"
    return OSVEnrichmentResult(
        status=status,  # type: ignore[arg-type]
        assessment_timestamp=ts,
        osv_api_base_url=api_base_url.rstrip("/"),
        cache=cache_cfg,
        dependency_results=dep_results,
        query_cache_index=query_cache_index,
        detail_cache_index=detail_cache_index,
        errors=all_errors,
        warnings=all_warnings,
        counts=counts,
        detail_limit=detail_limit,
    )
