from __future__ import annotations

from contextlib import contextmanager
import io
import json
import math
from pathlib import Path
import shutil
from urllib.error import HTTPError
import urllib.request as urlrequest

import pytest

from dep_risk.dependency_parser import DependencyParseResult, DependencyRecord
from dep_risk.osv_client import OSVClient, OSVClientConfigurationError, OSVClientError
from dep_risk.osv_enrichment import _not_checked_reason, build_osv_queries, enrich_dependencies_with_osv
from dep_risk.osv_models import ErrorRecord


def _dep(name: str, version: str, *, path: str | None = None, eligible: bool = True, env: str = "production", directness: str = "direct") -> DependencyRecord:
    p = path or f"node_modules/{name}"
    return DependencyRecord(
        package_name=name,
        package_version=version,
        package_path=p,
        directness=directness,
        environment=env,
        dependency_depth=1 if p.startswith("node_modules/") and p.count("/") == 1 else 2,
        optional=False,
        dev_optional=False,
        is_local_link=False,
        link_target=None,
        is_peer=False,
        is_installed=True,
        security_match_eligible=eligible,
        manifest_declared=True,
        name_resolution_source="packages_key_last_segment",
        record_status="valid" if eligible else "skipped_non_security_eligible",
        warnings=[],
        source_flags={},
    )


def _parse_result(records: list[DependencyRecord]) -> DependencyParseResult:
    return DependencyParseResult(
        status="parsed",
        project_path="C:/proj",
        manifest_path="C:/proj/package.json",
        lockfile_path="C:/proj/package-lock.json",
        lockfile_version=3,
        records=records,
        errors=[],
        warnings=[],
        s1_warnings=[],
    )


class FakeOSVClient(OSVClient):
    def __init__(self, responses: list[object], **kwargs):
        super().__init__(api_base_url="https://api.osv.dev", **kwargs)
        self.responses = list(responses)
        self.calls: list[dict] = []

    def _request_json(self, method: str, url: str, payload=None, *, timeout_seconds=None):  # type: ignore[override]
        self.calls.append({"method": method, "path": url, "payload": payload})
        if not self.responses:
            raise AssertionError("No more fake responses")
        nxt = self.responses.pop(0)
        if isinstance(nxt, OSVClientError):
            raise nxt
        if isinstance(nxt, HTTPError):
            status = int(getattr(nxt, "code", 500) or 500)
            code = "OSV_PAYLOAD_TOO_LARGE" if status == 413 else "OSV_HTTP_ERROR"
            retryable = status in {429, 500, 502, 503, 504}
            raise OSVClientError(ErrorRecord(code=code, message=f"HTTP {status}", retryable=retryable, http_status=status, source_url=url))
        if isinstance(nxt, Exception):
            raise nxt
        body = json.dumps(nxt).encode("utf-8")
        return nxt, {"status_code": 200, "headers": {}, "source_url": url, "retrieved_at": "2026-01-01T00:00:00Z", "response_hash": "sha256:test", "raw_response": nxt}


def _http_error(status: int, body: dict | str = "", headers: dict[str, str] | None = None) -> HTTPError:
    raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else str(body).encode("utf-8")
    return HTTPError(url="https://api.osv.dev/v1/querybatch", code=status, msg="err", hdrs=headers or {}, fp=io.BytesIO(raw))


def test_affected_batch_and_detail_enrichment(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01T00:00:00Z", "summary": "test", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": []}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("lodash", "4.17.20")]), client=client)
    assert res.status == "completed"
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.query_status == "success"
    assert dep.vulnerabilities[0].vuln_id == "GHSA-aaaa-bbbb-cccc"
    assert dep.affected_assessments[0].match_method == "osv_query_version_match"
    assert dep.affected_assessments[0].detail_consistent is True


def test_empty_results_is_no_known_vulnerabilities(tmp_path: Path):
    client = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("safe-pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "no_known_vulnerabilities"
    assert dep.query_status == "success"
    assert dep.pagination_complete is True


def test_incomplete_pagination_no_ids_is_unknown(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [], "next_page_token": "t1"}]},
        _http_error(500, {"error": "boom"}),
        _http_error(500, {"error": "boom"}),
        _http_error(500, {"error": "boom"}),
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "unknown"
    # a successful empty page followed by a failed page cannot prove no vulns
    assert dep.overall_vulnerability_status != "error"
    assert dep.overall_vulnerability_status != "no_known_vulnerabilities"
    assert dep.pagination_complete is False


def test_positive_ids_retained_when_later_pagination_fails(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-1", "modified": "2026-01-01T00:00:00Z"}], "next_page_token": "t1"}]},
        _http_error(500, {"error": "boom"}),
        {"id": "OSV-1", "modified": "2026-01-01T00:00:00Z", "summary": "s", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.pagination_complete is False
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-1"]
    assert any(w.code == "OSV_PAGINATION_INCOMPLETE" for w in dep.warnings)


def test_detail_fetch_failure_preserves_positive_match(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz", "modified": "2026-01-01T00:00:00Z"}]}]},
        _http_error(500, {"error": "detail fail"}),
        _http_error(500, {"error": "detail fail"}),
        _http_error(500, {"error": "detail fail"}),
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.vulnerabilities[0].vuln_id == "GHSA-xxxx-yyyy-zzzz"
    assert dep.vulnerabilities[0].detail_status == "error"
    assert dep.affected_assessments[0].affected_status == "affected"


def test_cache_hit_behavior(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-CACHED", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-CACHED", "modified": "2026-01-01T00:00:00Z", "summary": "cached", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir)
    res1 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    assert res1.dependency_results[0].overall_vulnerability_status == "affected"
    # second run with empty responses would fail if network used
    client2 = FakeOSVClient([], cache_dir=cache_dir)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2)
    dep2 = res2.dependency_results[0]
    assert dep2.overall_vulnerability_status == "affected"
    assert dep2.query_status == "success"
    assert dep2.vulnerabilities[0].source == "cache"


def test_offline_cache_miss(tmp_path: Path):
    client = OSVClient(cache_dir=tmp_path / "cache", offline=True)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "error"
    assert dep.query_status == "offline_cache_miss"


def test_malformed_osv_response(tmp_path: Path):
    client = FakeOSVClient([{"results": {"not": "a list"}}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "error"
    assert any(e.code == "OSV_INVALID_RESPONSE" for e in dep.errors)


def test_non_eligible_dependency_not_checked(tmp_path: Path):
    rec = _dep("local-pkg", "1.0.0", eligible=False)
    rec.is_local_link = True
    rec.record_status = "skipped_non_security_eligible"
    client = FakeOSVClient([], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([rec]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "not_checked"
    assert dep.query_status == "not_checked"
    assert client.calls == []


def test_transient_5xx_then_success_retries(tmp_path: Path):
    # Exercise real retry loop by mocking urlopen.
    import urllib.request as urlrequest

    class Resp:
        status = 200
        headers = {"content-type": "application/json"}
        def read(self):
            return json.dumps({"results": [{"vulns": []}]}).encode("utf-8")
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc, tb):
            return False

    calls = {"n": 0}
    real_urlopen = urlrequest.urlopen
    def fake_urlopen(req, timeout=0):
        calls["n"] += 1
        if calls["n"] == 1:
            raise HTTPError(url=req.full_url, code=500, msg="err", hdrs={"retry-after": "0"}, fp=io.BytesIO(b'{"e":1}'))
        return Resp()
    urlrequest.urlopen = fake_urlopen
    try:
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=1, backoff_seconds=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
        dep = res.dependency_results[0]
        assert dep.overall_vulnerability_status == "no_known_vulnerabilities"
        assert calls["n"] == 2
    finally:
        urlrequest.urlopen = real_urlopen


class _FakeHTTPResponse:
    def __init__(self, body, status: int = 200, headers: dict | None = None):
        self.status = status
        self.headers = headers or {"content-type": "application/json"}
        self._raw = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


@contextmanager
def _patched_urlopen(items):
    calls = []
    real_urlopen = urlrequest.urlopen
    seq = list(items)

    def fake_urlopen(req, timeout=0):
        calls.append({
            "method": req.get_method(),
            "url": req.full_url,
            "payload": json.loads(req.data.decode("utf-8")) if req.data else None,
        })
        nxt = seq.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        if isinstance(nxt, _FakeHTTPResponse):
            return nxt
        return _FakeHTTPResponse(nxt)

    urlrequest.urlopen = fake_urlopen
    try:
        yield calls
    finally:
        urlrequest.urlopen = real_urlopen


def _expire_cache(cache_dir: Path) -> None:
    for path in cache_dir.rglob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "expires_at" in data:
            data["expires_at"] = "2020-01-01T00:00:00Z"
            path.write_text(json.dumps(data), encoding="utf-8")


def _cache_files(cache_dir: Path) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in cache_dir.rglob("*.json")]


def test_offline_expired_ttl_cache_is_not_clean(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    _expire_cache(cache_dir)

    client2 = FakeOSVClient([], cache_dir=cache_dir, offline=True)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, offline=True)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.check_status == "checked_with_errors"
    assert dep.query_status == "success"
    assert dep.stale_used is True
    assert "expired_ttl" in dep.stale_reasons
    assert any(w.code == "OSV_STALE_CACHE_USED" for w in res.warnings)
    assert any(w.code == "OSV_STALE_CACHE_USED" for w in dep.warnings)
    assert res.query_cache_index[0]["stale_used"] is True
    assert res.query_cache_index[0]["stale_reason"] == "expired_ttl"
    assert res.counts["no_known_vulnerabilities"] == 0
    assert res.counts["unknown"] == 1
    assert res.counts["stale_cache_used"] == 1


def test_offline_refresh_policy_stale_cache_is_not_clean(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)

    client2 = FakeOSVClient([], cache_dir=cache_dir, offline=True, freshness_policy="refresh")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, offline=True, freshness_policy="refresh")
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.check_status == "checked_with_errors"
    assert dep.stale_used is True
    assert "freshness_refresh" in dep.stale_reasons
    assert res.query_cache_index[0]["stale_reason"] == "freshness_refresh"
    assert any(w.code == "OSV_STALE_CACHE_USED" for w in res.warnings)


def test_offline_stale_modified_detail_preserves_positive_evidence(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-STALE", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-STALE", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)

    for path in (cache_dir / "querybatch").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["response"]["results"][0]["vulns"][0]["modified"] = "2026-02-01T00:00:00Z"
        path.write_text(json.dumps(data), encoding="utf-8")

    client2 = FakeOSVClient([], cache_dir=cache_dir, offline=True)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, offline=True)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "affected"
    assert dep.check_status == "checked_with_errors"
    assert dep.stale_used is True
    assert "modified_mismatch" in dep.stale_reasons
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-STALE"]
    assert dep.vulnerabilities[0].detail_status == "stale_cache_hit"
    assert dep.vulnerabilities[0].detail_stale_reason == "modified_mismatch"
    assert dep.affected_assessments[0].detail_consistent is True
    assert res.detail_cache_index[0]["stale_used"] is True
    assert res.detail_cache_index[0]["stale_reason"] == "modified_mismatch"
    assert any(w.code == "OSV_STALE_CACHE_USED" for w in res.warnings)


def test_null_vulns_is_error_not_no_known_vulnerabilities(tmp_path: Path):
    client = FakeOSVClient([{"results": [{"vulns": None}]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "error"
    assert dep.check_status == "checked_with_errors"
    assert dep.pagination_complete is False
    assert any(e.code == "OSV_INVALID_RESPONSE" for e in dep.errors)
    assert res.counts["no_known_vulnerabilities"] == 0


def test_retain_raw_responses_false_omits_cached_bodies(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-PRIVATE", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-PRIVATE", "modified": "2026-01-01T00:00:00Z", "summary": "secret body"},
    ], cache_dir=cache_dir, retain_raw_responses=False)
    res1 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1, retain_raw_responses=False)
    assert res1.dependency_results[0].overall_vulnerability_status == "affected"
    envelopes = _cache_files(cache_dir)
    assert envelopes
    assert all(e.get("raw_response_retained") is False for e in envelopes if "raw_response_retained" in e)
    assert all(e.get("response") is None for e in envelopes if "response" in e)
    assert all("secret body" not in json.dumps(e) for e in envelopes)

    client2 = FakeOSVClient([], cache_dir=cache_dir, offline=True, retain_raw_responses=False)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, offline=True, retain_raw_responses=False)
    assert res2.dependency_results[0].query_status == "offline_cache_miss"
    assert res2.dependency_results[0].overall_vulnerability_status == "error"


def test_detail_empty_affected_warns_and_preserves_positive(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-EMPTY-AFF", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-EMPTY-AFF", "modified": "2026-01-01T00:00:00Z", "affected": []},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.vulnerabilities[0].vuln_id == "OSV-EMPTY-AFF"
    assert dep.affected_assessments[0].detail_consistent is False
    assert dep.affected_assessments[0].reason == "osv_reported_match_but_detail_missing_affected_entries"
    assert any(w.code == "OSV_DETAIL_INCONSISTENT" for w in dep.warnings)


def test_detail_non_npm_affected_warns_and_preserves_positive(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-PYPI", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-PYPI", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.affected_assessments[0].detail_consistent is False
    assert dep.affected_assessments[0].reason == "osv_reported_match_but_detail_has_no_npm_entries"
    assert any(w.code == "OSV_DETAIL_INCONSISTENT" for w in dep.warnings)


@pytest.mark.parametrize("kwargs,expected_code", [
    ({"cache_mode": "write_only"}, "OSV_CONFIG_INVALID_CACHE_MODE"),
    ({"freshness_policy": "always_refresh"}, "OSV_CONFIG_INVALID_FRESHNESS_POLICY"),
    ({"max_retries": -1}, "OSV_CONFIG_INVALID_MAX_RETRIES"),
    ({"cache_ttl_seconds": 0}, "OSV_CONFIG_INVALID_CACHE_TTL"),
    ({"backoff_seconds": -0.5}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"timeout_seconds": 0}, "OSV_CONFIG_INVALID_TIMEOUT"),
])
def test_invalid_client_configuration_rejected(tmp_path: Path, kwargs, expected_code):
    with pytest.raises(OSVClientConfigurationError) as client_exc:
        OSVClient(cache_dir=tmp_path / "cache", **kwargs)
    assert client_exc.value.code == expected_code
    with pytest.raises(OSVClientConfigurationError) as enrich_exc:
        enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), **kwargs)
    assert enrich_exc.value.code == expected_code


@pytest.mark.parametrize("kwargs", [
    {"cache_mode": "read_write", "freshness_policy": "use_cache_within_ttl", "max_retries": 0},
    {"cache_mode": "read_only", "freshness_policy": "refresh", "max_retries": 2},
    {"cache_mode": "off", "freshness_policy": "use_cache_within_ttl", "max_retries": 1},
])
def test_valid_client_configuration_accepted(tmp_path: Path, kwargs):
    client = OSVClient(cache_dir=tmp_path / "cache", **kwargs)
    assert client.max_retries == kwargs["max_retries"]


def test_cache_relocation_with_relative_snapshot_ref(tmp_path: Path):
    cache_a = tmp_path / "cache_a"
    cache_b = tmp_path / "cache_b"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-PORTABLE", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-PORTABLE", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_a)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    latest = cache_a / "vuln_details" / __import__("hashlib").sha256(b"OSV-PORTABLE").hexdigest() / "latest.json"
    data = json.loads(latest.read_text(encoding="utf-8"))
    assert not Path(data["snapshot_ref"]).is_absolute()
    shutil.copytree(cache_a, cache_b)

    client2 = FakeOSVClient([], cache_dir=cache_b, offline=True)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, offline=True)
    assert res2.dependency_results[0].overall_vulnerability_status == "affected"
    assert res2.dependency_results[0].vulnerabilities[0].vuln_id == "OSV-PORTABLE"


def test_conflicting_modified_timestamps_produce_warning_and_provenance(tmp_path: Path):
    records = [_dep("pkg-a", "1.0.0"), _dep("pkg-b", "1.0.0")]
    client = FakeOSVClient([
        {"results": [
            {"vulns": [{"id": "OSV-CONF", "modified": "2026-01-01T00:00:00Z"}]},
            {"vulns": [{"id": "OSV-CONF", "modified": "2026-02-01T00:00:00Z"}]},
        ]},
        {"id": "OSV-CONF", "modified": "2026-02-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg-a"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result(records), client=client)
    conflicts = [w for w in res.warnings if w.code == "OSV_MODIFIED_CONFLICT"]
    assert len(conflicts) == 1
    assert conflicts[0].context["modified_values"] == ["2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"]
    assert res.detail_cache_index[0]["modified_conflict"] is True
    assert res.detail_cache_index[0]["querybatch_modified"] == "2026-02-01T00:00:00Z"
    assert res.detail_cache_index[0]["querybatch_modified_values"] == ["2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"]
    assert res.dependency_results[0].vulnerabilities[0].querybatch_modified == "2026-01-01T00:00:00Z"
    assert res.dependency_results[1].vulnerabilities[0].querybatch_modified == "2026-02-01T00:00:00Z"
    assert all(d.overall_vulnerability_status == "affected" for d in res.dependency_results)


def test_eligible_counts_exclude_blank_name_or_version(tmp_path: Path):
    blank_version = _dep("pkg", "")
    blank_version.security_match_eligible = True
    blank_version.record_status = "valid"
    blank_name = _dep("", "1.0.0")
    blank_name.security_match_eligible = True
    blank_name.record_status = "valid"
    client = FakeOSVClient([], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([blank_version, blank_name]), client=client)
    assert client.calls == []
    assert res.counts["eligible"] == 0
    assert res.counts["s2_security_match_eligible"] == 2
    assert res.counts["not_checked"] == 2
    assert res.dependency_results[0].not_checked_reason == "missing_or_invalid_version"
    assert res.dependency_results[1].not_checked_reason == "missing_or_unresolved_package_name"


def test_missing_modified_within_ttl_reuses_cache_as_stale_without_refetch(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-NOMOD"}]}]},
        {"id": "OSV-NOMOD", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir)
    res1 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    assert res1.status == "completed"

    client2 = FakeOSVClient([], cache_dir=cache_dir)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2)
    dep2 = res2.dependency_results[0]
    assert client2.calls == []
    assert dep2.overall_vulnerability_status == "affected"
    assert dep2.vulnerabilities[0].detail_status == "stale_cache_hit"
    assert dep2.vulnerabilities[0].detail_stale_reason == "unverifiable_modified"
    assert dep2.stale_used is True
    assert any(w.code == "OSV_STALE_CACHE_USED" for w in res2.warnings)
    assert res2.status == "completed_with_errors"


def test_modified_mismatch_refetches_detail_and_preserves_snapshot(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-MOD", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-MOD", "modified": "2026-01-01T00:00:00Z", "summary": "old"},
    ], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    for path in (cache_dir / "querybatch").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["response"]["results"][0]["vulns"][0]["modified"] = "2026-02-01T00:00:00Z"
        path.write_text(json.dumps(data), encoding="utf-8")

    client2 = FakeOSVClient([
        {"id": "OSV-MOD", "modified": "2026-02-01T00:00:00Z", "summary": "new"},
    ], cache_dir=cache_dir)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2)
    dep2 = res2.dependency_results[0]
    assert dep2.overall_vulnerability_status == "affected"
    assert dep2.vulnerabilities[0].modified == "2026-02-01T00:00:00Z"
    assert dep2.vulnerabilities[0].detail_status == "fetched"
    assert dep2.stale_used is False
    assert res2.status == "completed"
    import hashlib
    snapshot_dir = cache_dir / "vuln_details" / hashlib.sha256(b"OSV-MOD").hexdigest()
    assert len([p for p in snapshot_dir.glob("*.json") if p.name != "latest.json"]) == 2


def test_repeated_pagination_token_stops_and_warns(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [], "next_page_token": "t1"}]},
        {"results": [{"vulns": [], "next_page_token": "t1"}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.pagination_complete is False
    assert any(w.code == "OSV_PAGINATION_LOOP" for w in res.warnings)
    assert dep.query_status == "success"


def test_max_pages_per_query_limit(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [], "next_page_token": "t1"}]},
        {"results": [{"vulns": [], "next_page_token": "t2"}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_pages_per_query=2)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.pagination_complete is False
    assert any(w.code == "OSV_PAGINATION_CAP_REACHED" for w in res.warnings)


def test_http_413_splits_batch_without_retry(tmp_path: Path):
    with _patched_urlopen([
        _http_error(413, {"error": "too large"}),
        {"results": [{"vulns": []}]},
        {"results": [{"vulns": []}]},
    ]) as calls:
        client = OSVClient(cache_dir=tmp_path / "cache")
        res = enrich_dependencies_with_osv(_parse_result([_dep("a", "1.0.0"), _dep("b", "1.0.0")]), client=client)
    assert len(calls) == 3
    assert len(calls[0]["payload"]["queries"]) == 2
    assert all(len(c["payload"]["queries"]) == 1 for c in calls[1:])
    assert all(d.overall_vulnerability_status == "no_known_vulnerabilities" for d in res.dependency_results)
    assert res.status == "completed"


def test_http_400_is_not_retried(tmp_path: Path):
    with _patched_urlopen([_http_error(400, {"error": "bad request"})]) as calls:
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=2, backoff_seconds=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    assert len(calls) == 1
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "error"
    assert dep.errors[0].http_status == 400
    assert dep.errors[0].retryable is False


@pytest.mark.parametrize("status", [429, 503])
def test_http_429_and_503_bounded_retries(tmp_path: Path, status):
    with _patched_urlopen([
        _http_error(status, {"error": "retry"}, headers={"retry-after": "0"}),
        {"results": [{"vulns": []}]},
    ]) as calls:
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=1, backoff_seconds=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    assert len(calls) == 2
    assert res.dependency_results[0].overall_vulnerability_status == "no_known_vulnerabilities"

    with _patched_urlopen([_http_error(status, {"error": "retry"}, headers={"retry-after": "0"}) for _ in range(3)]) as calls:
        client = OSVClient(cache_dir=tmp_path / "none", max_retries=2, backoff_seconds=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    assert len(calls) == 3
    assert res.dependency_results[0].overall_vulnerability_status == "error"
    assert res.dependency_results[0].errors[0].http_status == status


def test_multi_query_positional_response_mapping(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [
            {"vulns": [{"id": "OSV-A", "modified": "2026-01-01T00:00:00Z"}]},
            {"vulns": []},
        ]},
        {"id": "OSV-A", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "a"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("a", "1.0.0"), _dep("b", "2.0.0")]), client=client)
    assert res.dependency_results[0].overall_vulnerability_status == "affected"
    assert [v.vuln_id for v in res.dependency_results[0].vulnerabilities] == ["OSV-A"]
    assert res.dependency_results[1].overall_vulnerability_status == "no_known_vulnerabilities"


def test_response_length_mismatch(tmp_path: Path):
    client = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("a", "1.0.0"), _dep("b", "2.0.0")]), client=client)
    assert res.status == "completed_with_errors"
    assert all(any(e.code == "OSV_RESPONSE_LENGTH_MISMATCH" for e in d.errors) for d in res.dependency_results)


def test_deduplication_provenance_indexes_and_paths(tmp_path: Path):
    records = [
        _dep("lodash", "4.17.20", path="node_modules/lodash"),
        _dep("other", "1.0.0", path="node_modules/other"),
        _dep("lodash", "4.17.20", path="node_modules/a/node_modules/lodash"),
    ]
    queries = build_osv_queries(records)
    assert len(queries) == 2
    assert queries[0].query_key == "npm|lodash|4.17.20"
    assert queries[0].source_record_indexes == [0, 2]
    assert queries[0].source_package_paths == ["node_modules/lodash", "node_modules/a/node_modules/lodash"]

    client = FakeOSVClient([
        {"results": [
            {"vulns": [{"id": "OSV-DEDUP", "modified": "2026-01-01T00:00:00Z"}]},
            {"vulns": []},
        ]},
        {"id": "OSV-DEDUP", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result(records), client=client)
    assert len(res.dependency_results) == 3
    assert [d.package_path for d in res.dependency_results] == [r.package_path for r in records]
    assert res.dependency_results[0].overall_vulnerability_status == "affected"
    assert res.dependency_results[1].overall_vulnerability_status == "no_known_vulnerabilities"
    assert res.dependency_results[2].overall_vulnerability_status == "affected"


def test_detail_retrieval_cap_and_missing_detail_warning(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [
            {"id": "OSV-1", "modified": "2026-01-01T00:00:00Z"},
            {"id": "OSV-2", "modified": "2026-01-01T00:00:00Z"},
        ]}]},
        {"id": "OSV-1", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_vuln_details=1)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert dep.overall_vulnerability_status == "affected"
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-1", "OSV-2"]
    assert dep.vulnerabilities[0].detail_status == "fetched"
    assert dep.vulnerabilities[1].detail_status == "not_requested"
    assert dep.vulnerabilities[1].detail_error is None
    assert not any(w.code == "OSV_DETAIL_UNAVAILABLE" for w in dep.warnings)
    assert any(w.code == "OSV_DETAIL_LIMIT_REACHED" for w in res.warnings)
    assert res.detail_limit == {
        "max_vuln_details": 1,
        "unique_vuln_ids": 2,
        "detail_requests_attempted": 1,
        "detail_requests_skipped": 1,
        "truncated": True,
    }
    assert res.counts["detail_requested"] == 1
    assert res.counts["detail_skipped"] == 1
    assert len(res.detail_cache_index) == 1


@pytest.mark.parametrize("overrides,expected_reason", [
    ({"is_local_link": True, "security_match_eligible": False}, "local_link_not_eligible_for_external_version_matching"),
    ({"is_peer": True, "is_installed": False, "security_match_eligible": False}, "uninstalled_peer_not_installed_dependency"),
    ({"package_name": None}, "missing_or_unresolved_package_name"),
    ({"package_version": None}, "missing_or_invalid_version"),
    ({"security_match_eligible": False}, "record_not_security_match_eligible"),
])
def test_not_checked_reason_variants(overrides, expected_reason):
    data = _dep("pkg", "1.0.0").to_dict()
    data.update(overrides)
    assert _not_checked_reason(data) == expected_reason


def test_cache_read_only_mode(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)

    client2 = FakeOSVClient([], cache_dir=cache_dir, cache_mode="read_only")
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, cache_mode="read_only")
    assert res2.dependency_results[0].overall_vulnerability_status == "no_known_vulnerabilities"
    assert res2.query_cache_index[0]["cache_hit"] is True

    fresh_dir = tmp_path / "fresh_read_only"
    client3 = FakeOSVClient([], cache_dir=fresh_dir, cache_mode="read_only", offline=True)
    res3 = enrich_dependencies_with_osv(_parse_result([_dep("new-pkg", "1.0.0")]), client=client3, cache_mode="read_only", offline=True)
    assert res3.dependency_results[0].query_status == "offline_cache_miss"
    assert not any(fresh_dir.rglob("*.json"))


def test_cache_ttl_expiry_online_refreshes(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)
    _expire_cache(cache_dir)

    client2 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-REFRESH", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-REFRESH", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir)
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2)
    assert res2.dependency_results[0].overall_vulnerability_status == "affected"
    assert res2.query_cache_index[0]["cache_stale"] is True
    assert res2.query_cache_index[0]["stale_used"] is False
    assert res2.status == "completed"


def test_freshness_refresh_online_refetches(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=cache_dir)
    enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1)

    client2 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-FRESH", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-FRESH", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir, freshness_policy="refresh")
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, freshness_policy="refresh")
    assert res2.dependency_results[0].overall_vulnerability_status == "affected"
    assert res2.query_cache_index[0]["cache_stale"] is True
    assert res2.query_cache_index[0]["stale_reason"] == "freshness_refresh"
    assert res2.query_cache_index[0]["stale_used"] is False
    assert res2.status == "completed"


@pytest.mark.parametrize("batch_size", [0, -1, True, False, 1.5, "2"])
def test_invalid_batch_size_rejected(tmp_path: Path, batch_size):
    with pytest.raises(OSVClientConfigurationError) as exc:
        enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), batch_size=batch_size)
    assert exc.value.code == "OSV_CONFIG_INVALID_BATCH_SIZE"


@pytest.mark.parametrize("max_pages_per_query", [0, -1, True, False, 2.5, "3"])
def test_invalid_max_pages_per_query_rejected(tmp_path: Path, max_pages_per_query):
    with pytest.raises(OSVClientConfigurationError) as exc:
        enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), max_pages_per_query=max_pages_per_query)
    assert exc.value.code == "OSV_CONFIG_INVALID_MAX_PAGES_PER_QUERY"


@pytest.mark.parametrize("max_vuln_details", [-1, True, False, 1.5, "2"])
def test_invalid_max_vuln_details_rejected(tmp_path: Path, max_vuln_details):
    with pytest.raises(OSVClientConfigurationError) as exc:
        enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), max_vuln_details=max_vuln_details)
    assert exc.value.code == "OSV_CONFIG_INVALID_MAX_VULN_DETAILS"


@pytest.mark.parametrize("kwargs,expected_code", [
    ({"timeout_seconds": True}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": False}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": "10"}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": 0}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": -1.0}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": math.nan}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": math.inf}, "OSV_CONFIG_INVALID_TIMEOUT"),
    ({"backoff_seconds": True}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": False}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": "1"}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": -0.1}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": math.nan}, "OSV_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": math.inf}, "OSV_CONFIG_INVALID_BACKOFF"),
])
def test_numeric_config_validation_rejects_invalid_values(tmp_path: Path, kwargs, expected_code):
    with pytest.raises(OSVClientConfigurationError) as exc:
        OSVClient(cache_dir=tmp_path / "cache", **kwargs)
    assert exc.value.code == expected_code
    with pytest.raises(OSVClientConfigurationError) as exc:
        enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), **kwargs)
    assert exc.value.code == expected_code


def test_no_request_made_never_reports_no_known_vulnerabilities(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client = OSVClient(cache_dir=cache_dir, offline=True, cache_mode="off")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, batch_size=1, offline=True, cache_mode="off")
    dep = res.dependency_results[0]
    assert dep.query_status == "offline_cache_miss"
    assert dep.overall_vulnerability_status == "error"
    assert res.counts["no_known_vulnerabilities"] == 0
    assert not cache_dir.exists()


def test_followup_failure_after_empty_success_page_is_unknown_not_error(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [], "next_page_token": "t1"}]},
        _http_error(503, {"error": "follow-up failed"}),
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.overall_vulnerability_status != "error"
    assert dep.overall_vulnerability_status != "no_known_vulnerabilities"
    assert dep.check_status == "checked_with_errors"
    assert dep.query_status == "success"
    assert dep.pagination_complete is False
    assert any(w.code == "OSV_PAGINATION_INCOMPLETE" for w in dep.warnings)
    assert any(w.code == "OSV_PAGINATION_INCOMPLETE" for w in res.warnings)


def test_first_page_failure_without_success_page_is_error(tmp_path: Path):
    client = FakeOSVClient([
        _http_error(500, {"error": "first page failed"}),
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "error"
    assert dep.overall_vulnerability_status != "unknown"
    assert dep.check_status == "checked_with_errors"
    assert dep.query_status == "error"
    assert any(e.code == "OSV_HTTP_ERROR" for e in dep.errors)


def test_positive_ids_retained_on_followup_failure_without_unknown(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-POS", "modified": "2026-01-01T00:00:00Z"}], "next_page_token": "t1"}]},
        _http_error(503, {"error": "follow-up failed"}),
        {"id": "OSV-POS", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache", max_retries=0)
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_retries=0)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert dep.overall_vulnerability_status != "unknown"
    assert dep.pagination_complete is False
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-POS"]


def test_cache_mode_off_neither_reads_nor_writes(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    client1 = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-OFF", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-OFF", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=cache_dir, cache_mode="read_write")
    res1 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client1, cache_mode="read_write")
    assert res1.dependency_results[0].overall_vulnerability_status == "affected"
    before = {p.relative_to(cache_dir): p.read_bytes() for p in cache_dir.rglob("*.json")}
    assert before

    client2 = FakeOSVClient([
        {"results": [{"vulns": []}]},
    ], cache_dir=cache_dir, cache_mode="off")
    res2 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client2, cache_mode="off")
    assert len(client2.calls) == 1
    assert res2.dependency_results[0].overall_vulnerability_status == "no_known_vulnerabilities"
    assert res2.query_cache_index[0]["cache_hit"] is False
    after = {p.relative_to(cache_dir): p.read_bytes() for p in cache_dir.rglob("*.json")}
    assert after == before

    fresh_dir = tmp_path / "fresh_off"
    client3 = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=fresh_dir, cache_mode="off")
    res3 = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client3, cache_mode="off")
    assert res3.dependency_results[0].overall_vulnerability_status == "no_known_vulnerabilities"
    assert not fresh_dir.exists()


@pytest.mark.parametrize("kwargs", [
    {"max_vuln_details": 0},
    {"max_vuln_details": None},
    {"batch_size": 1},
    {"max_pages_per_query": 1},
])
def test_valid_enrichment_config_accepted(tmp_path: Path, kwargs):
    client = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, **kwargs)
    assert res.status == "completed"


def test_max_vuln_details_zero_skips_all_without_api_failure(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-ALL-SKIP", "modified": "2026-01-01T00:00:00Z"}]}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client, max_vuln_details=0)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert dep.overall_vulnerability_status == "affected"
    assert dep.vulnerabilities[0].detail_status == "not_requested"
    assert dep.vulnerabilities[0].detail_error is None
    assert not any(w.code == "OSV_DETAIL_UNAVAILABLE" for w in dep.warnings)
    assert any(w.code == "OSV_DETAIL_LIMIT_REACHED" for w in res.warnings)
    assert res.detail_limit == {
        "max_vuln_details": 0,
        "unique_vuln_ids": 1,
        "detail_requests_attempted": 0,
        "detail_requests_skipped": 1,
        "truncated": True,
    }
    assert len(client.calls) == 1


def test_top_level_warnings_include_dependency_inconsistency_without_duplicates(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-INCONSISTENT", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-INCONSISTENT", "modified": "2026-01-01T00:00:00Z", "affected": []},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    dep_inconsistent = [w for w in dep.warnings if w.code == "OSV_DETAIL_INCONSISTENT"]
    top_inconsistent = [w for w in res.warnings if w.code == "OSV_DETAIL_INCONSISTENT"]
    assert len(dep_inconsistent) == 1
    assert len(top_inconsistent) == 1
    assert top_inconsistent[0].context == dep_inconsistent[0].context
    assert len(res.warnings) == len({(w.code, w.message, json.dumps(w.context, sort_keys=True)) for w in res.warnings})


def test_malformed_only_vulns_is_unknown_not_no_known_vulnerabilities(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": None}, "bad-entry", {}]}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "unknown"
    assert dep.check_status == "checked_with_errors"
    assert dep.query_status == "success"
    assert dep.pagination_complete is False
    assert dep.vulnerabilities == []
    assert dep.affected_assessments == []
    assert res.counts["no_known_vulnerabilities"] == 0
    assert res.counts["unknown"] == 1
    malformed = [w for w in res.warnings if w.code == "OSV_MALFORMED_VULN_ENTRY"]
    assert len(malformed) == 1
    assert malformed[0].context["ignored_count"] == 3


def test_mixed_valid_and_malformed_vulns_preserves_affected_and_warning(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [
            {"id": "OSV-VALID", "modified": "2026-01-01T00:00:00Z"},
            {"id": None},
            "bad-entry",
        ]}]},
        {"id": "OSV-VALID", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert dep.overall_vulnerability_status == "affected"
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-VALID"]
    assert dep.affected_assessments[0].affected_status == "affected"
    assert dep.affected_assessments[0].detail_consistent is True
    malformed = [w for w in res.warnings if w.code == "OSV_MALFORMED_VULN_ENTRY"]
    assert len(malformed) == 1
    assert malformed[0].context["ignored_count"] == 2
    assert res.counts["affected"] == 1
    assert res.counts["unknown"] == 0


def test_empty_vulns_list_remains_no_known_vulnerabilities(tmp_path: Path):
    client = FakeOSVClient([{"results": [{"vulns": []}]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert dep.overall_vulnerability_status == "no_known_vulnerabilities"
    assert dep.check_status == "checked"
    assert dep.query_status == "success"
    assert dep.pagination_complete is True
    assert res.counts["no_known_vulnerabilities"] == 1
    assert not any(w.code == "OSV_MALFORMED_VULN_ENTRY" for w in res.warnings)


@pytest.mark.parametrize("empty_result", [{}, {"vulns": []}])
def test_successful_empty_object_and_empty_vulns_list_are_clean(tmp_path: Path, empty_result):
    client = FakeOSVClient([{"results": [empty_result]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("safe-pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert res.errors == []
    assert res.warnings == []
    assert dep.overall_vulnerability_status == "no_known_vulnerabilities"
    assert dep.check_status == "checked"
    assert dep.query_status == "success"
    assert dep.pagination_complete is True
    assert dep.errors == []
    assert res.counts["no_known_vulnerabilities"] == 1
    assert res.counts["errors"] == 0
    assert res.query_cache_index[0]["source"] == "live_api"
    assert res.query_cache_index[0]["retrieved_at"] == "2026-01-01T00:00:00Z"
    assert res.query_cache_index[0]["response_hash"] == "sha256:test"


def test_s3_affected_response_regression(tmp_path: Path):
    client = FakeOSVClient([
        {"results": [{"vulns": [{"id": "OSV-REG", "modified": "2026-01-01T00:00:00Z"}]}]},
        {"id": "OSV-REG", "modified": "2026-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}}]},
    ], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert dep.overall_vulnerability_status == "affected"
    assert [v.vuln_id for v in dep.vulnerabilities] == ["OSV-REG"]
    assert res.counts["affected"] == 1
    assert res.counts["no_known_vulnerabilities"] == 0


@pytest.mark.parametrize("bad_result", [{"vulns": None}, {"next_page_token": "t1"}, {"unexpected": "value"}])
def test_s3_unexpected_result_structures_remain_errors(tmp_path: Path, bad_result):
    client = FakeOSVClient([{"results": [bad_result]}], cache_dir=tmp_path / "cache")
    res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "error"
    assert dep.check_status == "checked_with_errors"
    assert any(e.code == "OSV_INVALID_RESPONSE" for e in dep.errors)
    assert res.counts["no_known_vulnerabilities"] == 0


def test_s3_invalid_json_remains_error(tmp_path: Path):
    with _patched_urlopen([b"not-json"]):
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "error"
    assert any(e.code == "OSV_INVALID_JSON" for e in dep.errors)
    assert res.counts["no_known_vulnerabilities"] == 0


def test_s3_http_api_failure_remains_error(tmp_path: Path):
    with _patched_urlopen([_http_error(400, {"error": "bad request"})]):
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "error"
    assert any(e.code == "OSV_HTTP_ERROR" and e.http_status == 400 for e in dep.errors)
    assert res.counts["no_known_vulnerabilities"] == 0


def test_osv_client_accepts_http_200_empty_object_as_clean(tmp_path: Path):
    with _patched_urlopen([_FakeHTTPResponse({"results": [{}]}, status=200)]):
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("safe-pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert res.errors == []
    assert res.warnings == []
    assert dep.overall_vulnerability_status == "no_known_vulnerabilities"
    assert dep.query_status == "success"
    assert res.counts["no_known_vulnerabilities"] == 1


@pytest.mark.parametrize("status", [204, 206])
def test_osv_client_rejects_non_200_success_status(tmp_path: Path, status):
    with _patched_urlopen([_FakeHTTPResponse({"results": [{}]}, status=status)]):
        client = OSVClient(cache_dir=tmp_path / "cache", max_retries=0)
        res = enrich_dependencies_with_osv(_parse_result([_dep("safe-pkg", "1.0.0")]), client=client)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_vulnerability_status == "error"
    assert dep.check_status == "checked_with_errors"
    assert any(e.code == "OSV_HTTP_ERROR" and e.http_status == status for e in dep.errors)
    assert res.counts["no_known_vulnerabilities"] == 0


