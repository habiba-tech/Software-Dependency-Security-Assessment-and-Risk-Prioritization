from __future__ import annotations

import ctypes
import hashlib
import io
import json
import math
import os
import stat
import sys
import tarfile
import types
from pathlib import Path
from typing import Any
from urllib import error as urlerror

import pytest

from dep_risk import openssf_client
from dep_risk.dependency_parser import DependencyParseResult, DependencyRecord
from dep_risk.openssf_client import DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_INDEX_BYTES, DEFAULT_MAX_MEMBER_COUNT, MAX_MAX_RETRIES, OFFICIAL_CODELOAD, OFFICIAL_REPO, OpenSSFClient, OpenSSFClientConfigurationError, OpenSSFClientError, compute_index_sha256
from dep_risk.openssf_enrichment import enrich_dependencies_with_openssf

_COMMIT_SHA = "a" * 40


def _dep(name: str, version: str, *, path: str | None = None, eligible: bool = True, directness: str = "direct", env: str = "production") -> DependencyRecord:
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


def _mal_record(record_id: str, name: str, versions: list[str] | None = None, *, ecosystem: str = "npm", withdrawn: str | None = None, aliases: list[str] | None = None, details: str = "malicious") -> dict:
    obj = {
        "schema_version": "1.5.0",
        "id": record_id,
        "modified": "2025-01-01T00:00:00Z",
        "published": "2025-01-01T00:00:00Z",
        "summary": f"Malicious code in {name} ({ecosystem})",
        "details": details,
        "affected": [{"package": {"ecosystem": ecosystem, "name": name}, "versions": versions or []}],
        "database_specific": {"malicious-packages-origins": [{"source": "test", "sha256": "abc", "id": record_id, "import_time": "2025-01-01T00:00:00Z", "modified_time": "2025-01-01T00:00:00Z", "versions": versions or []}]},
    }
    if withdrawn:
        obj["withdrawn"] = withdrawn
    if aliases:
        obj["aliases"] = aliases
    return obj


def _write_snapshot(tmp_path: Path, records: dict[str, dict], *, root_name: str = "snapshot") -> Path:
    root = tmp_path / root_name
    for rel, obj in records.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(obj), encoding="utf-8")
    return root


def _tar_snapshot(tmp_path: Path, records: dict[str, dict], name: str = "snapshot.tar.gz", *, root_prefix: str | None = "malicious-packages-main") -> Path:
    tar_path = tmp_path / name
    with tarfile.open(tar_path, "w:gz") as tf:
        for rel, obj in records.items():
            data = json.dumps(obj).encode("utf-8")
            member_name = f"{root_prefix}/{rel}" if root_prefix else rel
            info = tarfile.TarInfo(name=member_name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return tar_path


class _FakeResp:
    def __init__(self, data: bytes, status: int = 200, headers: dict[str, str] | None = None):
        self._data = data
        self._pos = 0
        self.status = status
        self.headers = headers or {}

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_confirmed_malicious_exact_version(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/evil-pkg/MAL-2025-0001.json": _mal_record("MAL-2025-0001", "evil-pkg", ["1.0.0", "1.0.1"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.1")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert res.status == "completed"
    assert dep.overall_malicious_status == "confirmed_malicious"
    assert dep.match_reason == "exact_affected_version_match"
    assert dep.matches[0].record_id == "MAL-2025-0001"
    assert dep.matches[0].version_match == "exact_version_match"


def test_no_matching_package_record(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/other/MAL-2025-0001.json": _mal_record("MAL-2025-0001", "other", ["1.0.0"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "not_found_in_snapshot"
    assert dep.match_reason == "no_matching_npm_record_in_snapshot"


def test_scoped_npm_package(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/@scope/pkg/MAL-2025-0002.json": _mal_record("MAL-2025-0002", "@scope/pkg", ["2.0.0"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("@scope/pkg", "2.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "confirmed_malicious"
    assert dep.matches[0].package_name == "@scope/pkg"


def test_ecosystem_mismatch_not_confirmed(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pypkg/MAL-2025-0003.json": _mal_record("MAL-2025-0003", "pypkg", ["1.0.0"], ecosystem="PyPI"),
    })
    # record is under npm path but ecosystem is PyPI; parser will not index it as npm package from affected
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pypkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "ecosystem_mismatch_inconclusive"


def test_duplicate_dependency_paths_preserved(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/dup/MAL-2025-0004.json": _mal_record("MAL-2025-0004", "dup", ["1.0.0"]),
    })
    records = [
        _dep("dup", "1.0.0", path="node_modules/a/node_modules/dup"),
        _dep("dup", "1.0.0", path="node_modules/b/node_modules/dup"),
    ]
    res = enrich_dependencies_with_openssf(_parse_result(records), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert len(res.dependency_results) == 2
    assert res.dependency_results[0].package_path != res.dependency_results[1].package_path
    assert all(r.overall_malicious_status == "confirmed_malicious" for r in res.dependency_results)


def test_duplicate_dataset_records_deterministic(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0005.json": _mal_record("MAL-2025-0005", "pkg", ["1.0.0"]),
        "osv/malicious/npm/pkg/MAL-2025-0006.json": _mal_record("MAL-2025-0006", "pkg", ["1.0.0"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "confirmed_malicious"
    ids = [m.record_id for m in dep.matches]
    assert ids == sorted(ids)
    assert len(ids) == 2


def test_exact_version_mismatch_not_confirmed(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0007.json": _mal_record("MAL-2025-0007", "pkg", ["1.0.0"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "2.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "name_match_but_version_evidence_inconclusive"


def test_name_match_but_no_version_evidence_is_unknown(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0008.json": _mal_record("MAL-2025-0008", "pkg", []),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"

    assert dep.match_reason == "name_match_but_version_evidence_inconclusive"


def test_withdrawn_record_not_confirmed(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0009.json": _mal_record("MAL-2025-0009", "pkg", ["1.0.0"], withdrawn="2025-02-01T00:00:00Z"),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "withdrawn_record_not_confirmable"
    assert dep.candidate_records and dep.candidate_records[0].withdrawn


def test_ambiguous_or_inconclusive_version_evidence(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0010.json": {
            **_mal_record("MAL-2025-0010", "pkg", []),
            "affected": [{"package": {"ecosystem": "npm", "name": "pkg"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
        }
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.2.3")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "name_match_but_version_evidence_inconclusive"


def test_invalid_record_does_not_become_no_match(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0011.json": _mal_record("MAL-2025-0011", "pkg", ["1.0.0"]),
    })
    bad = snap / "osv/malicious/npm/pkg/MAL-2025-0011.json"
    bad.write_text("{not json", encoding="utf-8")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status in {"unknown", "error"}
    assert dep.overall_malicious_status != "not_found_in_snapshot"


def test_missing_snapshot_offline_cache_miss_is_error_not_no_match(tmp_path: Path):
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(tmp_path / "cache"), offline=True)
    dep = res.dependency_results[0]
    assert res.status == "completed_with_errors"
    assert dep.overall_malicious_status == "error"
    assert dep.match_reason == "snapshot_unavailable"
    assert res.errors


def test_cache_reuse_local_snapshot(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0012.json": _mal_record("MAL-2025-0012", "pkg", ["1.0.0"]),
    })
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(cache))
    assert res1.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(cache), offline=True)
    assert res2.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    assert res2.errors == []


def test_local_pinned_snapshot_used(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0013.json": _mal_record("MAL-2025-0013", "pkg", ["1.0.0"]),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.snapshot.get("source_kind") == "local_path"


def test_remote_archive_sha256_verification_and_reuse(tmp_path: Path, monkeypatch):
    records = {"osv/malicious/npm/pkg/MAL-2025-0014.json": _mal_record("MAL-2025-0014", "pkg", ["1.0.0"])}
    tar_path = _tar_snapshot(tmp_path, records)
    archive_bytes = tar_path.read_bytes()
    calls = {"n": 0, "urls": []}

    def fake_urlopen(req, timeout=0):
        calls["n"] += 1
        calls["urls"].append(req.full_url)
        return _FakeResp(archive_bytes)

    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", fake_urlopen)
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache), offline=False)
    assert res1.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    assert res1.snapshot["snapshot_ref_requested"] == _COMMIT_SHA
    assert res1.snapshot["resolved_commit_sha"] is None
    assert res1.snapshot["commit_sha_provenance"] == "requested_pinned_sha_not_independently_resolved"
    assert calls["urls"] == [f"{OFFICIAL_CODELOAD}/{_COMMIT_SHA}"]
    assert calls["n"] == 1
    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache), offline=True)
    assert res2.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    assert res2.snapshot["snapshot_ref_requested"] == _COMMIT_SHA
    assert res2.snapshot["resolved_commit_sha"] is None
    assert res2.snapshot["commit_sha_provenance"] == "requested_pinned_sha_not_independently_resolved"
    assert calls["n"] == 1


def test_refresh_forces_redownload(tmp_path: Path, monkeypatch):
    records = {"osv/malicious/npm/pkg/MAL-2025-0015.json": _mal_record("MAL-2025-0015", "pkg", ["1.0.0"])}
    tar_path = _tar_snapshot(tmp_path, records)
    archive_bytes = tar_path.read_bytes()
    calls = {"n": 0}
    def fake_urlopen(req, timeout=0):
        calls["n"] += 1
        return _FakeResp(archive_bytes)
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", fake_urlopen)
    cache = tmp_path / "cache"
    enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache))
    enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache), refresh=True)
    assert calls["n"] == 2


def test_malformed_source_is_error_not_no_match(tmp_path: Path, monkeypatch):
    bad_bytes = b"not a tar"
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", lambda req, timeout=0: _FakeResp(bad_bytes))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "error"
    assert dep.match_reason == "snapshot_unavailable"


def test_preserves_input_order_and_source_record(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/a/MAL-2025-0016.json": _mal_record("MAL-2025-0016", "a", ["1.0.0"]),
    })
    recs = [
        _dep("z", "1.0.0", path="node_modules/z"),
        _dep("a", "1.0.0", path="node_modules/a"),
        _dep("link", "1.0.0", path="node_modules/link", eligible=False),
    ]
    recs[2].is_local_link = True
    recs[2].record_status = "skipped_non_security_eligible"
    parse = _parse_result(recs)
    res = enrich_dependencies_with_openssf(parse, snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert [r.package_path for r in res.dependency_results] == [r.package_path for r in recs]
    assert res.dependency_results[2].overall_malicious_status == "not_checked"
    assert res.dependency_results[2].source_record["package_name"] == "link"


def test_invalid_input_returns_invalid_status():
    res = enrich_dependencies_with_openssf(None)
    assert res.status == "invalid_input"
    assert res.errors[0].code == "OSF_INPUT_INVALID"


def test_ineligible_link_file_peer_workspace_not_checked(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0017.json": _mal_record("MAL-2025-0017", "pkg", ["1.0.0"]),
    })
    rec = _dep("pkg", "file:../pkg", path="node_modules/pkg", eligible=False)
    rec.is_local_link = True
    rec.record_status = "skipped_non_security_eligible"
    res = enrich_dependencies_with_openssf(_parse_result([rec]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "not_checked"
    assert "local_link" in (dep.not_checked_reason or "")


def _withdrawn_real_schema_record() -> dict:
    return {
        "modified": "2026-07-16T00:38:53Z",
        "published": "2026-06-11T07:16:13Z",
        "schema_version": "1.7.4",
        "id": "MAL-2026-5587",
        "summary": "Malicious code in 0x2ai-demo1 (npm)",
        "details": "Withdrawn false-positive report.",
        "affected": [{
            "package": {"ecosystem": "npm", "name": "0x2ai-demo1"},
            "versions": ["2.0.2", "1.2.0", "2.0.0"],
        }],
        "references": [{"type": "PACKAGE", "url": "https://www.npmjs.com/package/0x2ai-demo1/v/2.0.2"}],
        "database_specific": {
            "malicious-packages-origins": [{
                "id": "IN-MAL-2026-005669",
                "source": "amazon-inspector",
                "sha256": "b29f3d65354dd3bf54e23142f5c6577ad4c5a37b9ff109200309cbb6453b8c26",
                "versions": ["2.0.2"],
            }]
        },
        "withdrawn": "2026-07-16T00:38:53Z",
    }


def test_h1_withdrawn_directory_record_preserves_provenance(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/withdrawn/npm/0x2ai-demo1/MAL-2026-5587.json": _withdrawn_real_schema_record(),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("0x2ai-demo1", "2.0.2")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "withdrawn_record_not_confirmable"
    assert dep.matches == []
    assert len(dep.candidate_records) == 1
    ev = dep.candidate_records[0]
    assert ev.record_id == "MAL-2026-5587"
    assert ev.withdrawn == "2026-07-16T00:38:53Z"
    assert ev.withdrawn_path is True
    assert ev.source_path == "osv/withdrawn/npm/0x2ai-demo1/MAL-2026-5587.json"
    assert ev.origins and ev.origins[0]["source"] == "amazon-inspector"
    assert ev.references and ev.references[0]["type"] == "PACKAGE"
    assert "osv/withdrawn/npm/" in json.dumps(res.to_dict())


def test_h1_withdrawn_only_package_not_no_match(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/withdrawn/npm/@scope/pkg/MAL-2026-0001.json": {
            **_withdrawn_real_schema_record(),
            "id": "MAL-2026-0001",
            "affected": [{"package": {"ecosystem": "npm", "name": "@scope/pkg"}, "versions": ["3.0.0"]}],
        },
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("@scope/pkg", "3.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.overall_malicious_status != "not_found_in_snapshot"
    assert dep.match_reason == "withdrawn_record_not_confirmable"


def test_h1_withdrawn_record_in_tar_archive(tmp_path: Path):
    tar_path = _tar_snapshot(tmp_path, {
        "osv/withdrawn/npm/0x2ai-demo1/MAL-2026-5587.json": _withdrawn_real_schema_record(),
    })
    res = enrich_dependencies_with_openssf(_parse_result([_dep("0x2ai-demo1", "2.0.2")]), snapshot_path=str(tar_path), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "withdrawn_record_not_confirmable"
    assert dep.candidate_records[0].withdrawn_path is True


def test_h2_cached_manifest_verification_and_pointer(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0100.json": _mal_record("MAL-2025-0100", "pkg", ["1.0.0"]),
    })
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(cache))
    sid = res1.snapshot["snapshot_id"]
    cached_dir = cache / "snapshots" / sid
    index_path = cached_dir / "index.json"
    manifest_path = cached_dir / "manifest.json"

    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid, "index_sha256": "sha256:attacker-controlled"}), encoding="utf-8")
    fresh_cache = tmp_path / "empty_cache"
    res_missing = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(fresh_cache))
    assert res_missing.errors[0].code == "OSF_CACHE_MISS"

    original_index = index_path.read_text(encoding="utf-8")
    index = json.loads(original_index)
    index["packages"]["pkg"][0]["affected_versions"] = ["9.9.9"]
    index_path.write_text(json.dumps(index), encoding="utf-8")
    res_tampered = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res_tampered.errors[0].code == "OSF_HASH_MISMATCH"
    assert res_tampered.dependency_results[0].overall_malicious_status == "error"

    index_path.write_text(original_index, encoding="utf-8")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.pop("index_sha256")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    res_unverified = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res_unverified.errors[0].code == "OSF_HASH_MISMATCH"


def test_h2_tampered_cached_archive_detected(tmp_path: Path):
    tar_path = _tar_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0101.json": _mal_record("MAL-2025-0101", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(tar_path), cache_dir=str(cache))
    sid = res1.snapshot["snapshot_id"]
    archive_path = cache / "snapshots" / sid / "archive.tar.gz"
    assert archive_path.exists()
    archive_path.write_bytes(b"tampered archive")
    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(cache / "snapshots" / sid), cache_dir=str(tmp_path / "alt_cache"))
    assert res2.errors and res2.errors[0].code == "OSF_HASH_MISMATCH"
    assert res2.dependency_results[0].overall_malicious_status == "error"


def test_h3_centralized_hash_and_cached_dir_reload(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {
        "osv/malicious/npm/pkg/MAL-2025-0102.json": _mal_record("MAL-2025-0102", "pkg", ["1.0.0"]),
    })
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(cache))
    sid = res1.snapshot["snapshot_id"]
    cached_dir = cache / "snapshots" / sid
    index = json.loads((cached_dir / "index.json").read_text(encoding="utf-8"))
    manifest = json.loads((cached_dir / "manifest.json").read_text(encoding="utf-8"))
    expected_sha = compute_index_sha256(index)
    assert expected_sha == manifest["index_sha256"] == res1.snapshot["index_sha256"]

    res_alt = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(cached_dir), cache_dir=str(tmp_path / "alt_cache"))
    assert res_alt.errors == []
    assert res_alt.dependency_results[0].overall_malicious_status == "confirmed_malicious"

    res_refresh = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(cached_dir), cache_dir=str(cache), refresh=True)
    assert res_refresh.errors == []
    assert res_refresh.dependency_results[0].overall_malicious_status == "confirmed_malicious"


def test_m1_no_newest_cache_selection(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0103.json": _mal_record("MAL-2025-0103", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(cache))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), cache_dir=str(cache), offline=True)
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.errors[0].code == "OSF_SNAPSHOT_REQUIRED"


def test_m2_invalid_refs_rejected(tmp_path: Path, monkeypatch):
    def fail_urlopen(req, timeout=0):
        raise AssertionError("urlopen must not be called for invalid refs")
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", fail_urlopen)
    for bad_ref in ["main", "https://example.invalid/openssf.tar.gz", "abc1234", "g" * 40]:
        res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=bad_ref, cache_dir=str(tmp_path / "cache"), offline=False)
        assert res.dependency_results[0].overall_malicious_status == "error"
        assert res.errors[0].code == "OSF_INVALID_SNAPSHOT_REF"


def test_m4_malformed_records_container_returns_invalid_input():
    for bad_result in [
        {"status": "parsed", "records": 123},
        {"status": "parsed", "records": "not-a-list"},
        {"status": "parsed"},
        {"is_valid": True, "records": {"a": 1}},
    ]:
        res = enrich_dependencies_with_openssf(bad_result)
        assert res.status == "invalid_input"
        assert res.errors[0].code == "OSF_INPUT_INVALID"


def test_m5_size_limits(tmp_path: Path, monkeypatch):
    records = {"osv/malicious/npm/pkg/MAL-2025-0104.json": _mal_record("MAL-2025-0104", "pkg", ["1.0.0"])}
    tar_path = _tar_snapshot(tmp_path, records)
    archive_bytes = tar_path.read_bytes()
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", lambda req, timeout=0: _FakeResp(archive_bytes))

    small_client = OpenSSFClient(cache_dir=str(tmp_path / "cache1"), max_download_bytes=10)
    res_download = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, client=small_client, offline=False)
    assert res_download.errors and res_download.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert res_download.dependency_results[0].overall_malicious_status == "error"

    member_client = OpenSSFClient(cache_dir=str(tmp_path / "cache2"), max_member_bytes=10)
    res_member = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(tar_path), client=member_client)
    assert res_member.errors and res_member.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"

    uncompressed_client = OpenSSFClient(cache_dir=str(tmp_path / "cache3"), max_archive_uncompressed_bytes=10)
    res_total = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(tar_path), client=uncompressed_client)
    assert res_total.errors and res_total.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"


def test_l2_and_l3_counts_and_injected_client_config(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0105.json": _mal_record("MAL-2025-0105", "pkg", ["1.0.0"])})
    bad_input = {"status": "parsed", "records": [{"package_name": "pkg", "package_version": None, "security_match_eligible": True, "package_path": "node_modules/pkg"}]}
    client = OpenSSFClient(cache_dir=str(tmp_path / "client_cache"), cache_mode="read_only", retain_raw_snapshot=False)
    res = enrich_dependencies_with_openssf(bad_input, snapshot_path=str(snap), client=client)
    assert res.counts["eligible"] == 0
    assert res.counts["not_checked"] == 1
    assert res.cache["mode"] == "read_only"
    assert res.cache["dir"] == str(tmp_path / "client_cache")
    assert res.cache["retain_raw_snapshot"] is False


def test_l4_invalid_record_reason(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0106.json": _mal_record("MAL-2025-0106", "pkg", ["1.0.0"])})
    (snap / "osv/malicious/npm/pkg/MAL-2025-0106.json").write_text("{bad json", encoding="utf-8")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "unknown"
    assert dep.match_reason == "invalid_or_unreadable_record"
    assert dep.errors and dep.errors[0].context.get("invalid_reason") == "OSF_INVALID_JSON"


def test_l5_affected_entries_in_index(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0107.json": _mal_record("MAL-2025-0107", "pkg", ["1.0.0"])})
    index, _meta, _warnings = OpenSSFClient(cache_dir=str(tmp_path / "cache")).load_snapshot(snapshot_path=str(snap))
    entry = index["packages"]["pkg"][0]
    assert entry["affected_entries"][0]["versions"] == ["1.0.0"]


def test_l6_rootless_tar_archive(tmp_path: Path):
    tar_path = _tar_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0108.json": _mal_record("MAL-2025-0108", "pkg", ["1.0.0"])}, root_prefix=None)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(tar_path), cache_dir=str(tmp_path / "cache"))
    assert res.errors == []
    assert res.dependency_results[0].overall_malicious_status == "confirmed_malicious"


def test_incomplete_index_not_false_no_match(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/other/MAL-2025-0201.json": _mal_record("MAL-2025-0201", "other", ["1.0.0"])})
    unreadable = snap / "osv/malicious/npm/unknown-pkg/sub/MAL-2025-0200.json"
    unreadable.parent.mkdir(parents=True, exist_ok=True)
    unreadable.write_text("{bad json", encoding="utf-8")

    res = enrich_dependencies_with_openssf(
        _parse_result([_dep("safe-pkg", "1.0.0"), _dep("other", "2.0.0")]),
        snapshot_path=str(snap),
        cache_dir=str(tmp_path / "cache"),
    )
    assert res.errors and any(e.code == "OSF_INVALID_JSON" for e in res.errors)
    assert any(e.context.get("source_path") == "osv/malicious/npm/unknown-pkg/sub/MAL-2025-0200.json" for e in res.errors)
    safe_dep, other_dep = res.dependency_results
    assert safe_dep.overall_malicious_status == "unknown"
    assert safe_dep.match_reason == "dataset_processing_incomplete"
    assert other_dep.overall_malicious_status == "unknown"
    assert other_dep.match_reason == "name_match_but_version_evidence_inconclusive"
    for dep in res.dependency_results:
        assert dep.check_status == "checked_with_errors"
        assert any(e.code == "OSF_INDEX_INCOMPLETE" for e in dep.errors)
    assert res.counts["not_found_in_snapshot"] == 0
    assert res.counts["unknown"] == 2
    assert res.snapshot["snapshot_id"]


def test_warnings_do_not_block_no_match(tmp_path: Path):
    tar_path = _tar_snapshot(tmp_path, {"osv/malicious/npm/other/MAL-2025-0203.json": _mal_record("MAL-2025-0203", "other", [])})
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(tar_path), cache_dir=str(tmp_path / "cache"))
    assert res.errors == []
    assert any(e.code == "OSF_NO_VERSION_EVIDENCE" for e in res.warnings)
    dep = res.dependency_results[0]
    assert dep.overall_malicious_status == "not_found_in_snapshot"
    assert dep.match_reason == "no_matching_npm_record_in_snapshot"


def test_local_directory_content_based_cache(tmp_path: Path):
    rel = "osv/malicious/npm/pkg/MAL-2025-0202.json"
    root = _write_snapshot(tmp_path, {rel: _mal_record("MAL-2025-0202", "pkg", ["1.0.0"])}, root_name="local_snap")
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(cache))
    assert res1.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    first_id = res1.snapshot["snapshot_id"]

    (root / rel).write_text(json.dumps(_mal_record("MAL-2025-0202", "pkg", ["2.0.0"])), encoding="utf-8")
    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(cache))
    assert res2.errors == []
    assert res2.snapshot["snapshot_id"] != first_id
    assert res2.dependency_results[0].overall_malicious_status == "unknown"
    assert res2.dependency_results[0].match_reason == "name_match_but_version_evidence_inconclusive"

    res3 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "2.0.0")]), snapshot_path=str(root), cache_dir=str(cache))
    assert res3.snapshot["snapshot_id"] == res2.snapshot["snapshot_id"]
    assert res3.dependency_results[0].overall_malicious_status == "confirmed_malicious"


def test_withdrawn_invalid_record_preserves_provenance(tmp_path: Path):
    rel = "osv/withdrawn/npm/withdrawn-pkg/MAL-2026-9999.json"
    root = tmp_path / "withdrawn_dir"
    bad = root / rel
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_text("{bad json", encoding="utf-8")
    tar_path = tmp_path / "withdrawn.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        data = b"{bad json"
        info = tarfile.TarInfo(name=f"malicious-packages-main/{rel}")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    for label, snap in [("dir", root), ("archive", tar_path)]:
        res = enrich_dependencies_with_openssf(_parse_result([_dep("withdrawn-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / f"cache_{label}"))
        dep = res.dependency_results[0]
        assert dep.overall_malicious_status == "unknown", label
        assert dep.matches == [], label
        assert dep.errors and dep.errors[0].context.get("invalid_reason") == "OSF_INVALID_JSON", label
        assert dep.errors[0].context.get("withdrawn_path") is True, label
        assert len(dep.candidate_records) == 1, label
        ev = dep.candidate_records[0]
        assert ev.withdrawn_path is True, label
        assert ev.source_path == rel, label
        assert ev.version_match == "inconclusive", label
        assert "osv/withdrawn/npm/" in json.dumps(res.to_dict()), label


def test_archive_member_count_limit(tmp_path: Path):
    records = {f"osv/malicious/npm/pkg{i}/MAL-2025-020{i}.json": _mal_record(f"MAL-2025-020{i}", f"pkg{i}", ["1.0.0"]) for i in range(3)}
    tar_path = _tar_snapshot(tmp_path, records)
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_member_count=2)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg0", "1.0.0")]), snapshot_path=str(tar_path), client=client)
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "too many members" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"


def _index_snapshot_record_count(packages: Any) -> int:
    if not isinstance(packages, dict):
        return 0
    count = 0
    for records in packages.values():
        if not isinstance(records, list):
            continue
        for rec in records:
            if isinstance(rec, dict) and rec.get("_invalid_record") is not True:
                count += 1
    return count


def _index_snapshot_scanned_count(packages: Any) -> int:
    if not isinstance(packages, dict):
        return 0
    count = 0
    for records in packages.values():
        if not isinstance(records, list):
            continue
        for rec in records:
            if isinstance(rec, dict):
                count += 1
    return count


def _dummy_index_record(idx: int, package_name: str = "pkg") -> dict[str, Any]:
    rid = f"MAL-2026-9000-{idx}"
    return {
        "record_id": rid,
        "ecosystem": "npm",
        "package_name": package_name,
        "source_path": f"osv/malicious/npm/{package_name}/{rid}.json",
        "affected_versions": ["1.0.0"],
        "has_ranges": False,
    }


def _write_index_snapshot(tmp_path: Path, packages: Any, *, root_name: str = "index_snap", omit_packages: bool = False) -> Path:
    root = tmp_path / root_name
    root.mkdir(parents=True, exist_ok=True)
    sid = "test-schema-index"
    npm_record_count = _index_snapshot_record_count(packages)
    scanned_count = _index_snapshot_scanned_count(packages)
    manifest = {
        "snapshot_id": sid,
        "index_sha256": None,
        "archive_sha256": None,
        "archive_retained": False,
        "source_repo": "https://github.com/ossf/malicious-packages",
        "source_kind": "local_path",
        "source_location": str(root),
        "retrieved_at": "2026-01-01T00:00:00Z",
        "npm_record_count": npm_record_count,
        "license": "Apache-2.0",
    }
    index = {"index_schema_version": 1, "snapshot": dict(manifest), "npm_record_count_indexed": npm_record_count, "record_count_scanned": scanned_count}
    if not omit_packages:
        index["packages"] = packages
    index["snapshot"]["index_sha256"] = compute_index_sha256(index)
    manifest["index_sha256"] = index["snapshot"]["index_sha256"]
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def test_index_schema_missing_packages_is_error(tmp_path: Path):
    snap = _write_index_snapshot(tmp_path, None, root_name="missing_packages", omit_packages=True)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_PACKAGES_MISSING"
    assert res.errors[0].context["snapshot_id"] == "test-schema-index"
    assert res.errors[0].context["source_location"] == str(snap)
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0
    assert res.snapshot["snapshot_id"] == "test-schema-index"


def test_index_schema_packages_wrong_type_is_error(tmp_path: Path):
    snap = _write_index_snapshot(tmp_path, [], root_name="list_packages")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.errors and res.errors[0].code == "OSF_INDEX_PACKAGES_INVALID"
    assert res.errors[0].context["actual_type"] == "list"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


@pytest.mark.parametrize("packages,expected_code,expected_key", [
    ({"pkg": {"record_id": "MAL-2025-0300"}}, "OSF_INDEX_RECORDS_INVALID", "pkg"),
    ({"pkg": ["not-an-object"]}, "OSF_INDEX_RECORD_INVALID", "pkg"),
    ({"pkg": [{"record_id": "MAL-2025-0300"}]}, "OSF_INDEX_RECORD_INVALID", "pkg"),
    ({"": []}, "OSF_INDEX_PACKAGE_KEY_INVALID", ""),
])
def test_index_schema_malformed_packages_rejected(tmp_path: Path, packages, expected_code, expected_key):
    snap = _write_index_snapshot(tmp_path, packages, root_name="schema_index")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.errors and res.errors[0].code == expected_code
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0
    if expected_key:
        assert res.errors[0].context["package_name"] == expected_key


def test_valid_complete_index_still_no_match(tmp_path: Path):
    raw = _write_snapshot(tmp_path / "raw", {"osv/malicious/npm/other/MAL-2025-0301.json": _mal_record("MAL-2025-0301", "other", ["1.0.0"])})
    valid_index, _meta, _warnings = OpenSSFClient(cache_dir=str(tmp_path / "gen_cache")).load_snapshot(snapshot_path=str(raw))
    snap = _write_index_snapshot(tmp_path, valid_index["packages"], root_name="valid_index")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.errors == []
    assert res.dependency_results[0].overall_malicious_status == "not_found_in_snapshot"
    assert res.dependency_results[0].match_reason == "no_matching_npm_record_in_snapshot"


def test_cached_manifest_archive_not_retained_is_usable(tmp_path: Path, monkeypatch):
    records = {"osv/malicious/npm/pkg/MAL-2025-0302.json": _mal_record("MAL-2025-0302", "pkg", ["1.0.0"])}
    tar_path = _tar_snapshot(tmp_path, records)
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", lambda req, timeout=0: _FakeResp(tar_path.read_bytes()))
    cache = tmp_path / "cache"
    client1 = OpenSSFClient(cache_dir=str(cache), retain_raw_snapshot=False, offline=False)
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, client=client1)
    assert res1.errors == []
    assert res1.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    assert res1.snapshot["archive_retained"] is False
    assert res1.snapshot["archive_sha256"]
    sid = res1.snapshot["snapshot_id"]
    assert not (cache / "snapshots" / sid / "archive.tar.gz").exists()

    client2 = OpenSSFClient(cache_dir=str(cache), retain_raw_snapshot=False, offline=True)
    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, client=client2)
    assert res2.errors == []
    assert res2.dependency_results[0].overall_malicious_status == "confirmed_malicious"
    assert any(w.code == "OSF_RAW_ARCHIVE_NOT_RETAINED" for w in res2.warnings)


def test_cached_manifest_missing_required_archive_is_integrity_error(tmp_path: Path, monkeypatch):
    records = {"osv/malicious/npm/pkg/MAL-2025-0303.json": _mal_record("MAL-2025-0303", "pkg", ["1.0.0"])}
    tar_path = _tar_snapshot(tmp_path, records)
    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", lambda req, timeout=0: _FakeResp(tar_path.read_bytes()))
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache), offline=False)
    assert res1.errors == []
    sid = res1.snapshot["snapshot_id"]
    archive_path = cache / "snapshots" / sid / "archive.tar.gz"
    assert archive_path.exists()
    archive_path.unlink()

    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(cache), offline=True)
    assert res2.errors and res2.errors[0].code == "OSF_CACHE_INTEGRITY_ERROR"
    assert res2.errors[0].context["snapshot_id"] == sid
    assert res2.errors[0].context["archive_retained"] is True
    assert res2.dependency_results[0].overall_malicious_status == "error"
    assert res2.counts["not_found_in_snapshot"] == 0


def test_index_package_key_mismatch_is_error_not_no_match(tmp_path: Path):
    mismatched = {
        "record_id": "MAL-2025-0400",
        "ecosystem": "npm",
        "package_name": "other-pkg",
        "affected_versions": ["1.0.0"],
        "has_ranges": False,
        "source_path": "osv/malicious/npm/other-pkg/MAL-2025-0400.json",
    }
    snap = _write_index_snapshot(tmp_path, {"pkg": [mismatched]}, root_name="key_mismatch")
    res = enrich_dependencies_with_openssf(
        _parse_result([_dep("pkg", "1.0.0"), _dep("safe-pkg", "1.0.0")]),
        snapshot_path=str(snap),
        cache_dir=str(tmp_path / "cache"),
    )
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_PACKAGE_NAME_MISMATCH"
    assert res.errors[0].context["package_key"] == "pkg"
    assert res.errors[0].context["record_package_name"] == "other-pkg"
    for dep in res.dependency_results:
        assert dep.overall_malicious_status == "error"
        assert dep.match_reason == "invalid_index_schema"
    assert res.counts["not_found_in_snapshot"] == 0


def test_cached_index_package_key_mismatch_is_error_not_no_match(tmp_path: Path):
    raw = _write_snapshot(tmp_path / "raw", {"osv/malicious/npm/pkg/MAL-2025-0401.json": _mal_record("MAL-2025-0401", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(cache))
    assert res1.errors == []
    sid = res1.snapshot["snapshot_id"]
    cached = cache / "snapshots" / sid
    index = json.loads((cached / "index.json").read_text(encoding="utf-8"))
    index["packages"]["pkg"][0]["package_name"] = "other-pkg"
    new_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = new_sha
    (cached / "index.json").write_text(json.dumps(index), encoding="utf-8")
    manifest = json.loads((cached / "manifest.json").read_text(encoding="utf-8"))
    manifest["index_sha256"] = new_sha
    (cached / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid}), encoding="utf-8")

    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res2.errors and res2.errors[0].code == "OSF_INDEX_PACKAGE_NAME_MISMATCH"
    assert res2.errors[0].context["package_key"] == "pkg"
    assert res2.errors[0].context["record_package_name"] == "other-pkg"
    assert res2.dependency_results[0].overall_malicious_status == "error"
    assert res2.dependency_results[0].match_reason == "invalid_index_schema"
    assert res2.counts["not_found_in_snapshot"] == 0


def test_local_directory_member_count_limit(tmp_path: Path):
    records = {f"osv/malicious/npm/pkg{i}/MAL-2025-041{i}.json": _mal_record(f"MAL-2025-041{i}", f"pkg{i}", ["1.0.0"]) for i in range(3)}
    snap = _write_snapshot(tmp_path, records, root_name="dir_count")
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_member_count=2)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg0", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "too many files" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_local_directory_member_size_limit(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0420.json": _mal_record("MAL-2025-0420", "pkg", ["1.0.0"], details="x" * 500)}, root_name="dir_size")
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_member_bytes=10)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "exceeds size limit" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_local_directory_total_size_limit(tmp_path: Path):
    records = {f"osv/malicious/npm/pkg{i}/MAL-2025-043{i}.json": _mal_record(f"MAL-2025-043{i}", f"pkg{i}", ["1.0.0"]) for i in range(2)}
    snap = _write_snapshot(tmp_path, records, root_name="dir_total")
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_member_bytes=100000, max_archive_uncompressed_bytes=10)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg0", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "total size limit" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


@pytest.mark.parametrize("kwargs,expected_code", [
    ({"cache_mode": "off"}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": "write_only"}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": ["read_write"]}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": {"read_write"}}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": 1}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": None}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"offline": "yes"}, "OSF_CONFIG_INVALID_OFFLINE"),
    ({"timeout_seconds": 0}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": -1.0}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": True}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": math.nan}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"timeout_seconds": math.inf}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"max_retries": -1}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"max_retries": 1.5}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"max_retries": True}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"max_retries": MAX_MAX_RETRIES + 1}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"max_index_bytes": 0}, "OSF_CONFIG_INVALID_MAX_INDEX_BYTES"),
    ({"max_index_bytes": True}, "OSF_CONFIG_INVALID_MAX_INDEX_BYTES"),
    ({"max_local_directories": 0}, "OSF_CONFIG_INVALID_MAX_LOCAL_DIRECTORIES"),
    ({"max_local_depth": -1}, "OSF_CONFIG_INVALID_MAX_LOCAL_DEPTH"),
    ({"backoff_seconds": -0.1}, "OSF_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": math.nan}, "OSF_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": math.inf}, "OSF_CONFIG_INVALID_BACKOFF"),
    ({"backoff_seconds": True}, "OSF_CONFIG_INVALID_BACKOFF"),
    ({"retain_raw_snapshot": "no"}, "OSF_CONFIG_INVALID_RETAIN_RAW_SNAPSHOT"),
    ({"user_agent": ""}, "OSF_CONFIG_INVALID_USER_AGENT"),
    ({"max_download_bytes": 0}, "OSF_CONFIG_INVALID_MAX_DOWNLOAD_BYTES"),
    ({"max_download_bytes": True}, "OSF_CONFIG_INVALID_MAX_DOWNLOAD_BYTES"),
    ({"max_archive_uncompressed_bytes": 0}, "OSF_CONFIG_INVALID_MAX_ARCHIVE_UNCOMPRESSED_BYTES"),
    ({"max_archive_uncompressed_bytes": -5}, "OSF_CONFIG_INVALID_MAX_ARCHIVE_UNCOMPRESSED_BYTES"),
    ({"max_member_bytes": 0}, "OSF_CONFIG_INVALID_MAX_MEMBER_BYTES"),
    ({"max_member_bytes": "10"}, "OSF_CONFIG_INVALID_MAX_MEMBER_BYTES"),
    ({"max_member_count": 0}, "OSF_CONFIG_INVALID_MAX_MEMBER_COUNT"),
    ({"max_member_count": False}, "OSF_CONFIG_INVALID_MAX_MEMBER_COUNT"),
    ({"max_archive_entries": 0}, "OSF_CONFIG_INVALID_MAX_ARCHIVE_ENTRIES"),
    ({"max_archive_entries": -1}, "OSF_CONFIG_INVALID_MAX_ARCHIVE_ENTRIES"),
    ({"max_archive_entries": True}, "OSF_CONFIG_INVALID_MAX_ARCHIVE_ENTRIES"),
    ({"cache_dir": 123}, "OSF_CONFIG_INVALID_CACHE_DIR"),
])
def test_invalid_client_configuration_rejected(kwargs, expected_code):
    with pytest.raises(OpenSSFClientConfigurationError) as exc:
        OpenSSFClient(**kwargs)
    assert exc.value.code == expected_code


@pytest.mark.parametrize("kwargs,expected_code", [
    ({"cache_mode": "off"}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"cache_mode": ["read_write"]}, "OSF_CONFIG_INVALID_CACHE_MODE"),
    ({"max_retries": -1}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"max_retries": MAX_MAX_RETRIES + 1}, "OSF_CONFIG_INVALID_MAX_RETRIES"),
    ({"timeout_seconds": 0}, "OSF_CONFIG_INVALID_TIMEOUT"),
    ({"backoff_seconds": -1}, "OSF_CONFIG_INVALID_BACKOFF"),
    ({"offline": 1}, "OSF_CONFIG_INVALID_OFFLINE"),
    ({"refresh": "yes"}, "OSF_CONFIG_INVALID_REFRESH"),
    ({"refresh": 1}, "OSF_CONFIG_INVALID_REFRESH"),
    ({"refresh": None}, "OSF_CONFIG_INVALID_REFRESH"),
])
def test_invalid_enrichment_configuration_rejected(kwargs, expected_code):
    with pytest.raises(OpenSSFClientConfigurationError) as exc:
        enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), **kwargs)
    assert exc.value.code == expected_code


def test_load_snapshot_rejects_invalid_refresh(tmp_path: Path):
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"))
    with pytest.raises(OpenSSFClientConfigurationError) as exc:
        client.load_snapshot(snapshot_ref=_COMMIT_SHA, refresh="yes")
    assert exc.value.code == "OSF_CONFIG_INVALID_REFRESH"


class _FakeStat:
    def __init__(self, size: int, *, mode: int | None = None, dev: int = 1, ino: int = 1):
        self.st_size = size
        self.st_mode = stat.S_IFREG | 0o600 if mode is None else mode
        self.st_dev = dev
        self.st_ino = ino
        self.st_file_attributes = 0


class _FakeDirEntry:
    def __init__(self, name: str, path: str, *, symlink: bool = False, is_dir: bool = False, size: int = 0):
        self.name = name
        self.path = path
        self._symlink = symlink
        self._dir = is_dir
        self._size = size

    def is_symlink(self) -> bool:
        return self._symlink

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        assert not self._symlink
        return self._dir

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        assert not self._symlink
        return not self._dir

    def stat(self, *, follow_symlinks: bool = True) -> _FakeStat:
        assert not self._symlink
        return _FakeStat(self._size)


class _FakeScandir:
    def __init__(self, entries: list[_FakeDirEntry]):
        self._entries = entries

    def __enter__(self):
        return iter(self._entries)

    def __exit__(self, exc_type, exc, tb):
        return False


@pytest.mark.parametrize("entry_name,is_dir", [("escape.json", False), ("osv", True)])
def test_local_symlink_entry_rejected(tmp_path: Path, monkeypatch, entry_name: str, is_dir: bool):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_mal_record("MAL-2026-9001", "evil-pkg", ["1.0.0"])), encoding="utf-8")
    snap = tmp_path / "snapshot"
    snap.mkdir()
    opened: list[str] = []
    original_open = Path.open

    def guarded_open(self, *args, **kwargs):
        opened.append(str(self))
        assert Path(self).resolve() != outside.resolve()
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    monkeypatch.setattr(os, "scandir", lambda path: _FakeScandir([_FakeDirEntry(entry_name, str(outside), symlink=True, is_dir=is_dir)]))

    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_UNSAFE_LOCAL_PATH"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["confirmed_malicious"] == 0
    assert res.counts["not_found_in_snapshot"] == 0
    assert not any(str(outside) in call for call in opened)


def test_local_symlink_root_rejected(tmp_path: Path, monkeypatch):
    snap = tmp_path / "snapshot"
    snap.mkdir()
    original_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: True if self == snap else original_is_symlink(self))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_UNSAFE_LOCAL_PATH"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_local_real_symlink_escape_rejected_if_supported(tmp_path: Path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_mal_record("MAL-2026-9002", "evil-pkg", ["1.0.0"])), encoding="utf-8")
    snap = tmp_path / "snapshot"
    snap.mkdir()
    try:
        (snap / "escape.json").symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation requires elevated privileges: {exc}")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_UNSAFE_LOCAL_PATH"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["confirmed_malicious"] == 0
    assert res.counts["not_found_in_snapshot"] == 0


def test_local_directory_depth_limit(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0440.json": _mal_record("MAL-2025-0440", "pkg", ["1.0.0"])}, root_name="dir_depth")
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_local_depth=1)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "depth limit" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"


def test_local_directory_directory_count_limit(tmp_path: Path):
    snap = _write_snapshot(tmp_path, {"osv/malicious/npm/pkg/MAL-2025-0441.json": _mal_record("MAL-2025-0441", "pkg", ["1.0.0"])}, root_name="dir_dirs")
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_local_directories=2)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert "too many directories" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"


@pytest.mark.parametrize(
    "limit_kwargs,expected_fragment",
    [
        ({"max_member_count": 1}, "too many files"),
        ({"max_local_directories": 1}, "too many directories"),
        ({"max_local_depth": 1}, "depth limit"),
        ({"max_archive_uncompressed_bytes": 1}, "total size limit"),
    ],
)
def test_local_directory_traversal_enforces_limits_incrementally(tmp_path: Path, monkeypatch, limit_kwargs, expected_fragment):
    root = tmp_path / "big"
    root.mkdir()
    (root / "a.json").write_text("{}", encoding="utf-8")
    (root / "b.json").write_text("{}", encoding="utf-8")
    sub = root / "sub"
    sub.mkdir()
    (sub / "c.json").write_text("{}", encoding="utf-8")
    deep = sub / "deep"
    deep.mkdir()
    (deep / "d.json").write_text("{}", encoding="utf-8")
    opened: list[str] = []
    original_open = openssf_client._open_no_follow_fd

    def tracked_open(path, *, want_dir, rel):
        if not want_dir:
            opened.append(str(path))
        return original_open(path, want_dir=want_dir, rel=rel)

    monkeypatch.setattr(openssf_client, "_open_no_follow_fd", tracked_open)
    client = OpenSSFClient(cache_dir=None, **limit_kwargs)
    with pytest.raises(OpenSSFClientError) as exc:
        list(client._iter_local_tree_files(root))
    assert exc.value.error_record.code == "OSF_ARCHIVE_TOO_LARGE"
    assert expected_fragment in exc.value.error_record.message
    assert opened == []


def test_indexed_directory_separate_limits_allow_large_index_manifest_archive(tmp_path: Path):
    root = tmp_path / "indexed_ok"
    root.mkdir()
    archive_bytes = b"Z" * 200
    archive_sha = f"sha256:{__import__('hashlib').sha256(archive_bytes).hexdigest()}"
    index = {
        "index_schema_version": 1,
        "generated_at": "2026-01-01T00:00:00Z",
        "record_count_scanned": 0,
        "npm_record_count_indexed": 0,
        "packages": {},
        "errors": [],
        "warnings": [],
        "snapshot": {},
        "padding": "i" * 300,
    }
    manifest = {
        "snapshot_id": "indexed-dir-ok",
        "source_repo": OFFICIAL_REPO,
        "snapshot_ref_requested": None,
        "resolved_commit_sha": None,
        "commit_sha_provenance": None,
        "retrieved_at": "2026-01-01T00:00:00Z",
        "source_kind": "local_path",
        "source_location": str(root),
        "archive_sha256": archive_sha,
        "index_sha256": None,
        "npm_record_count": 0,
        "license": "Apache-2.0",
        "archive_retained": True,
        "padding": "m" * 120,
    }
    index["snapshot"] = {k: v for k, v in manifest.items() if k != "padding"}
    index_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = index_sha
    manifest["index_sha256"] = index_sha
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "archive.tar.gz").write_bytes(archive_bytes)
    index_size = (root / "index.json").stat().st_size
    manifest_size = (root / "manifest.json").stat().st_size
    assert index_size > 80 and manifest_size > 80 and len(archive_bytes) > 80
    client = OpenSSFClient(cache_dir=None, max_member_bytes=80, max_index_bytes=max(index_size, manifest_size) + 10, max_download_bytes=len(archive_bytes))
    loaded_index, meta, warnings = client.load_snapshot(snapshot_path=str(root))
    assert warnings == []
    assert meta.snapshot_id == "indexed-dir-ok"
    assert loaded_index["snapshot"]["index_sha256"] == meta.index_sha256


@pytest.mark.parametrize("name,limit_kwargs,expected_code", [
    ("index.json", {"max_index_bytes": 10, "max_member_bytes": 10, "max_download_bytes": 10_000}, "OSF_INDEX_TOO_LARGE"),
    ("manifest.json", {"max_index_bytes": 10, "max_member_bytes": 10, "max_download_bytes": 10_000}, "OSF_INDEX_TOO_LARGE"),
    ("archive.tar.gz", {"max_download_bytes": 10, "max_member_bytes": 10, "max_index_bytes": 10_000}, "OSF_ARCHIVE_TOO_LARGE"),
])
def test_indexed_directory_rejects_files_exceeding_appropriate_limits(tmp_path: Path, name: str, limit_kwargs: dict[str, int], expected_code: str):
    root = tmp_path / f"indexed_bad_{name.replace('.', '_')}"
    root.mkdir()
    archive_bytes = b"Z" * 200
    archive_sha = f"sha256:{__import__('hashlib').sha256(archive_bytes).hexdigest()}"
    index = {"index_schema_version": 1, "generated_at": "2026-01-01T00:00:00Z", "record_count_scanned": 0, "npm_record_count_indexed": 0, "packages": {}, "errors": [], "warnings": [], "snapshot": {}, "padding": "i" * (400 if name == "index.json" else 0)}
    manifest = {"snapshot_id": "indexed-dir-bad", "source_repo": OFFICIAL_REPO, "snapshot_ref_requested": None, "resolved_commit_sha": None, "commit_sha_provenance": None, "retrieved_at": "2026-01-01T00:00:00Z", "source_kind": "local_path", "source_location": str(root), "archive_sha256": archive_sha, "index_sha256": None, "npm_record_count": 0, "license": "Apache-2.0", "archive_retained": True, "padding": "m" * (1200 if name == "manifest.json" else 0)}
    index["snapshot"] = {k: v for k, v in manifest.items() if k != "padding"}
    index_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = index_sha
    manifest["index_sha256"] = index_sha
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "archive.tar.gz").write_bytes(archive_bytes)
    # ensure only the targeted file exceeds the selected limit
    if name in {"index.json", "manifest.json"}:
        other = "manifest.json" if name == "index.json" else "index.json"
        limit_kwargs = {**limit_kwargs, "max_index_bytes": (root / name).stat().st_size - 1}
        assert (root / name).stat().st_size > limit_kwargs["max_index_bytes"]
        assert (root / other).stat().st_size <= limit_kwargs["max_index_bytes"]
        assert (root / "archive.tar.gz").stat().st_size <= limit_kwargs["max_download_bytes"]
    else:
        limit_kwargs = {**limit_kwargs, "max_index_bytes": max((root / "index.json").stat().st_size, (root / "manifest.json").stat().st_size)}
        assert (root / name).stat().st_size > limit_kwargs["max_download_bytes"]
        assert (root / "index.json").stat().st_size <= limit_kwargs["max_index_bytes"]
        assert (root / "manifest.json").stat().st_size <= limit_kwargs["max_index_bytes"]
    client = OpenSSFClient(cache_dir=None, **limit_kwargs)
    with pytest.raises(OpenSSFClientError) as exc:
        client.load_snapshot(snapshot_path=str(root))
    assert exc.value.error_record.code == expected_code
    assert str(root / name) in str(exc.value.error_record.context.get("path", ""))


def test_local_directory_snapshot_identity_uses_verified_read_content(tmp_path: Path, monkeypatch):
    rel = "osv/malicious/npm/pkg/MAL-2026-9010.json"
    snap = _write_snapshot(tmp_path, {rel: _mal_record("MAL-2026-9010", "pkg", ["1.0.0"])}, root_name="stable")
    original_no_follow = openssf_client._open_no_follow_fd
    changed = {"done": False}
    real_file = snap / rel

    def mutating_no_follow_open(path: Path, *, want_dir: bool, rel: str | None):
        if Path(path) == real_file and not want_dir and not changed["done"]:
            changed["done"] = True
            real_file.write_text(json.dumps(_mal_record("MAL-2026-9010", "pkg", ["1.0.0", "9.9.9", "10.0.0"])), encoding="utf-8")
        return original_no_follow(path, want_dir=want_dir, rel=rel)

    monkeypatch.setattr(openssf_client, "_open_no_follow_fd", mutating_no_follow_open)
    client = OpenSSFClient(cache_dir=None)
    with pytest.raises(OpenSSFClientError) as exc:
        client.load_snapshot(snapshot_path=str(snap))
    assert exc.value.error_record.code == "OSF_FILE_CHANGED_DURING_SCAN"


def test_local_directory_snapshot_id_is_deterministic_for_same_content(tmp_path: Path):
    records = {"osv/malicious/npm/pkg/MAL-2026-9011.json": _mal_record("MAL-2026-9011", "pkg", ["1.0.0"])}
    snap1 = _write_snapshot(tmp_path / "a", records, root_name="snap")
    snap2 = _write_snapshot(tmp_path / "b", records, root_name="snap")
    client = OpenSSFClient(cache_dir=None)
    idx1, meta1, w1 = client.load_snapshot(snapshot_path=str(snap1))
    idx2, meta2, w2 = client.load_snapshot(snapshot_path=str(snap2))
    assert w1 == w2 == []
    assert meta1.snapshot_id == meta2.snapshot_id
    assert idx1["packages"] == idx2["packages"]


def test_local_file_size_change_during_read_rejected(tmp_path: Path, monkeypatch):
    rel = "osv/malicious/npm/pkg/MAL-2026-9003.json"
    snap = _write_snapshot(tmp_path, {rel: _mal_record("MAL-2026-9003", "pkg", ["1.0.0"])}, root_name="changing")
    initial_size = (snap / rel).stat().st_size
    target_st = (snap / rel).stat()
    calls = {"n": 0}
    wrapped = {"done": False}
    original_fdopen = os.fdopen
    real_fstat = os.fstat

    class _ChangingSizeReader:
        def __init__(self, f):
            self._f = f

        def __enter__(self):
            self._f.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._f.__exit__(exc_type, exc, tb)

        def fileno(self):
            return -7

        def read(self, size: int = -1) -> bytes:
            return self._f.read(size)

    def guarded_fdopen(fd, mode="r", *args, **kwargs):
        if mode == "rb" and not wrapped["done"]:
            st = real_fstat(fd)
            if (st.st_dev, st.st_ino) == (target_st.st_dev, target_st.st_ino):
                wrapped["done"] = True
                return _ChangingSizeReader(original_fdopen(fd, mode, *args, **kwargs))
        return original_fdopen(fd, mode, *args, **kwargs)

    def guarded_fstat(fd):
        if fd == -7:
            calls["n"] += 1
            return _FakeStat(initial_size if calls["n"] == 1 else initial_size + 100)
        return real_fstat(fd)

    monkeypatch.setattr(os, "fdopen", guarded_fdopen)
    monkeypatch.setattr(os, "fstat", guarded_fstat)
    client = OpenSSFClient(cache_dir=None)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_FILE_CHANGED_DURING_SCAN"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_local_file_enlarged_during_read_enforces_bounded_read(tmp_path: Path, monkeypatch):
    rel = "osv/malicious/npm/pkg/MAL-2026-9004.json"
    snap = _write_snapshot(tmp_path, {rel: _mal_record("MAL-2026-9004", "pkg", ["1.0.0"])}, root_name="enlarged")
    requested: list[int] = []
    original_fdopen = os.fdopen
    real_fstat = os.fstat
    max_member_bytes = (snap / rel).stat().st_size + 500
    fake_stat = _FakeStat(5)
    target_st = (snap / rel).stat()

    class _ExpandingReader:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def fileno(self):
            return -1

        def read(self, size: int = -1) -> bytes:
            assert size is not None and size >= 0
            requested.append(size)
            return b"x" * size

    def guarded_fdopen(fd, mode="r", *args, **kwargs):
        if mode == "rb":
            st = real_fstat(fd)
            if (st.st_dev, st.st_ino) == (target_st.st_dev, target_st.st_ino):
                return _ExpandingReader()
        return original_fdopen(fd, mode, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", guarded_fdopen)
    monkeypatch.setattr(os, "fstat", lambda fd: fake_stat if fd == -1 else real_fstat(fd))
    client = OpenSSFClient(cache_dir=None, max_member_bytes=max_member_bytes)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(snap), client=client)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_ARCHIVE_TOO_LARGE"
    assert requested
    assert all(size == max_member_bytes + 1 for size in requested)
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


class _CountingErrorBody(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.requests: list[int | None] = []

    def read(self, size: int | None = -1) -> bytes:
        self.requests.append(size)
        return super().read(-1 if size is None else size)


def test_http_error_body_read_is_bounded(tmp_path: Path, monkeypatch):
    body = _CountingErrorBody(b"E" * 100000)

    def fake_urlopen(req, timeout=0):
        raise urlerror.HTTPError(req.full_url, 500, "server error", {}, body)

    monkeypatch.setattr("dep_risk.openssf_client.urlrequest.urlopen", fake_urlopen)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_ref=_COMMIT_SHA, cache_dir=str(tmp_path / "cache"), max_retries=0)
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_HTTP_ERROR"
    assert len(res.errors[0].context["body_preview"]) == 300
    assert body.requests == [300]
    assert res.dependency_results[0].overall_malicious_status == "error"


def _rewrite_index_snapshot(root: Path, mutate) -> None:
    index_path = root / "index.json"
    manifest_path = root / "manifest.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mutate(index, manifest)
    new_sha = compute_index_sha256(index)
    if isinstance(index.get("snapshot"), dict) and "index_sha256" in index["snapshot"]:
        index["snapshot"]["index_sha256"] = new_sha
    manifest["index_sha256"] = new_sha
    index_path.write_text(json.dumps(index), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


@pytest.mark.parametrize("version", [None, "1", 2, True])
def test_index_schema_version_missing_or_unsupported_rejected(tmp_path: Path, version):
    snap = _write_index_snapshot(tmp_path, {}, root_name="schema_version")

    def mutate(index, manifest):
        if version is None:
            index.pop("index_schema_version", None)
        else:
            index["index_schema_version"] = version

    _rewrite_index_snapshot(snap, mutate)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_SCHEMA_VERSION_UNSUPPORTED"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


@pytest.mark.parametrize("mutate,expected_code", [
    (lambda index, manifest: manifest.pop("source_repo"), "OSF_METADATA_MISSING_FIELD"),
    (lambda index, manifest: manifest.__setitem__("npm_record_count", "0"), "OSF_METADATA_INVALID_FIELD"),
    (lambda index, manifest: (manifest.__setitem__("archive_retained", True), manifest.__setitem__("archive_sha256", None)), "OSF_METADATA_MISSING_INTEGRITY"),
    (lambda index, manifest: index["snapshot"].pop("index_sha256"), "OSF_METADATA_MISSING_INTEGRITY"),
    (lambda index, manifest: manifest.__setitem__("license", "MIT"), "OSF_METADATA_MISMATCH"),
])
def test_snapshot_metadata_invalid_or_inconsistent_rejected(tmp_path: Path, mutate, expected_code: str):
    snap = _write_index_snapshot(tmp_path, {}, root_name="metadata_check")
    _rewrite_index_snapshot(snap, mutate)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snap), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == expected_code
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_snapshot_metadata_source_repo_must_match_official(tmp_path: Path):
    raw = _write_index_snapshot(tmp_path, {}, root_name="wrong_repo")

    def mutate(index, manifest):
        manifest["source_repo"] = "https://github.com/example/not-malicious-packages"
        if isinstance(index.get("snapshot"), dict):
            index["snapshot"]["source_repo"] = manifest["source_repo"]

    _rewrite_index_snapshot(raw, mutate)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_METADATA_INVALID_SOURCE_REPO"
    assert res.dependency_results[0].overall_malicious_status == "error"


def test_index_file_size_limit_uses_index_limit(tmp_path: Path):
    raw = _write_index_snapshot(tmp_path, {}, root_name="large_index")
    index_path = raw / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["padding"] = "x" * 2000
    index_path.write_text(json.dumps(index), encoding="utf-8")
    client = OpenSSFClient(cache_dir=None, max_index_bytes=index_path.stat().st_size - 1, max_member_bytes=50)
    with pytest.raises(OpenSSFClientError) as exc:
        client.load_snapshot(snapshot_path=str(index_path))
    assert exc.value.error_record.code == "OSF_INDEX_TOO_LARGE"


def test_index_file_within_index_limit_loads_despite_small_member_limit(tmp_path: Path):
    raw = _write_index_snapshot(tmp_path, {"ok": [{"record_id": "MAL-2026-9999", "ecosystem": "npm", "package_name": "ok", "source_path": "osv/malicious/npm/ok/MAL-2026-9999.json", "record_sha256": "sha256:00", "published": None, "modified": None, "summary": "s", "details": "d", "affected_versions": ["1.0.0"], "has_ranges": False, "affected_entries": [], "withdrawn_path": False, "origins": [], "references": []}]}, root_name="ok_index")
    index_path = raw / "index.json"
    size = index_path.stat().st_size
    client = OpenSSFClient(cache_dir=None, max_index_bytes=size + 1024, max_member_bytes=50)
    index, meta, warnings = client.load_snapshot(snapshot_path=str(index_path))
    assert warnings == []
    assert meta.source_repo == OFFICIAL_REPO
    assert len(index["packages"]["ok"]) == 1


def test_cached_manifest_index_metadata_mismatch_rejected(tmp_path: Path):
    raw = _write_snapshot(tmp_path / "raw", {"osv/malicious/npm/pkg/MAL-2026-9005.json": _mal_record("MAL-2026-9005", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    res1 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(cache))
    assert res1.errors == []
    sid = res1.snapshot["snapshot_id"]
    manifest_path = cache / "snapshots" / sid / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["license"] = "MIT"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid}), encoding="utf-8")

    res2 = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res2.status == "completed_with_errors"
    assert res2.errors and res2.errors[0].code == "OSF_METADATA_MISMATCH"
    assert res2.dependency_results[0].overall_malicious_status == "error"
    assert res2.counts["not_found_in_snapshot"] == 0


def _substitute_before_file_open(monkeypatch, target: Path, replacement_bytes: bytes) -> None:
    original = openssf_client._open_no_follow_fd
    armed = {"done": False}

    def guarded(path: Path, *, want_dir: bool, rel: str | None):
        if not want_dir and Path(path) == target and not armed["done"]:
            armed["done"] = True
            staged = target.parent / (target.name + ".evil")
            staged.write_bytes(replacement_bytes)
            os.replace(staged, target)
        return original(path, want_dir=want_dir, rel=rel)

    monkeypatch.setattr(openssf_client, "_open_no_follow_fd", guarded)


def _evil_index_bytes(index: dict) -> bytes:
    evil_index = dict(index)
    evil_index["packages"] = {"evil-pkg": [{
        "record_id": "MAL-2026-EVIL1",
        "ecosystem": "npm",
        "package_name": "evil-pkg",
        "source_path": "osv/malicious/npm/evil-pkg/MAL-2026-EVIL1.json",
        "record_sha256": "sha256:" + "0" * 64,
        "affected_versions": ["1.0.0"],
        "has_ranges": False,
    }]}
    evil_index["npm_record_count_indexed"] = 1
    snapshot = dict(index["snapshot"])
    evil_index["snapshot"] = snapshot
    snapshot["index_sha256"] = compute_index_sha256(evil_index)
    return json.dumps(evil_index).encode("utf-8")


def test_indexed_directory_index_substitution_after_validation_rejected(tmp_path: Path, monkeypatch):
    root = _write_index_snapshot(tmp_path, {}, root_name="index_race")
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    _substitute_before_file_open(monkeypatch, root / "index.json", _evil_index_bytes(index))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_FILE_CHANGED_DURING_SCAN"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["confirmed_malicious"] == 0
    assert res.counts["not_found_in_snapshot"] == 0


def test_indexed_directory_manifest_substitution_after_validation_rejected(tmp_path: Path, monkeypatch):
    root = _write_index_snapshot(tmp_path, {}, root_name="manifest_race")
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    manifest["npm_record_count"] = 999
    _substitute_before_file_open(monkeypatch, root / "manifest.json", json.dumps(manifest).encode("utf-8"))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_FILE_CHANGED_DURING_SCAN"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.snapshot.get("npm_record_count") != 999
    assert res.counts["not_found_in_snapshot"] == 0


def test_indexed_directory_archive_substitution_after_validation_rejected(tmp_path: Path, monkeypatch):
    root = _write_index_snapshot(tmp_path, {}, root_name="archive_race")
    archive_bytes = b"Z" * 128
    (root / "archive.tar.gz").write_bytes(archive_bytes)

    def mutate(index, manifest):
        archive_sha = f"sha256:{hashlib.sha256(archive_bytes).hexdigest()}"
        manifest["archive_sha256"] = archive_sha
        manifest["archive_retained"] = True
        index["snapshot"]["archive_sha256"] = archive_sha
        index["snapshot"]["archive_retained"] = True

    _rewrite_index_snapshot(root, mutate)
    evil_archive = _tar_snapshot(tmp_path, {"osv/malicious/npm/evil-pkg/MAL-2026-EVIL2.json": _mal_record("MAL-2026-EVIL2", "evil-pkg", ["1.0.0"])}, name="evil.tar.gz")
    _substitute_before_file_open(monkeypatch, root / "archive.tar.gz", evil_archive.read_bytes())
    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_FILE_CHANGED_DURING_SCAN"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["confirmed_malicious"] == 0
    assert res.counts["not_found_in_snapshot"] == 0


def test_raw_directory_tree_substitution_after_validation_rejected(tmp_path: Path, monkeypatch):
    rel = "osv/malicious/npm/safe-pkg/MAL-2026-9012.json"
    root = _write_snapshot(tmp_path, {rel: _mal_record("MAL-2026-9012", "safe-pkg", ["1.0.0"])}, root_name="raw_race")
    evil_bytes = json.dumps(_mal_record("MAL-2026-EVIL3", "evil-pkg", ["1.0.0"])).encode("utf-8")
    _substitute_before_file_open(monkeypatch, root / rel, evil_bytes)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("evil-pkg", "1.0.0"), _dep("safe-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_FILE_CHANGED_DURING_SCAN"
    assert res.counts["confirmed_malicious"] == 0
    assert res.counts["not_found_in_snapshot"] == 0
    assert all(r.overall_malicious_status == "error" for r in res.dependency_results)


@pytest.mark.parametrize("bad_value", [None, True, False, "0", -1, 1.5, [], {}])
def test_invalid_npm_record_count_indexed_in_local_index_rejected(tmp_path: Path, bad_value):
    root = _write_index_snapshot(tmp_path, {}, root_name="bad_count_local")
    _rewrite_index_snapshot(root, lambda index, manifest: index.__setitem__("npm_record_count_indexed", bad_value))
    client = OpenSSFClient(cache_dir=None)
    with pytest.raises(OpenSSFClientError) as exc:
        client.load_snapshot(snapshot_path=str(root / "index.json"))
    assert exc.value.error_record.code == "OSF_INDEX_RECORD_COUNT_INVALID"
    with pytest.raises(OpenSSFClientError) as exc:
        client.load_snapshot(snapshot_path=str(root))
    assert exc.value.error_record.code == "OSF_INDEX_RECORD_COUNT_INVALID"


@pytest.mark.parametrize("bad_value", [None, True, False, "0", -1, 1.5, [], {}])
def test_invalid_npm_record_count_indexed_in_cached_index_rejected(tmp_path: Path, bad_value):
    raw = _write_snapshot(tmp_path / "raw", {"osv/malicious/npm/pkg/MAL-2026-9020.json": _mal_record("MAL-2026-9020", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    first = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(cache))
    assert first.errors == []
    sid = first.snapshot["snapshot_id"]
    index_path = cache / "snapshots" / sid / "index.json"
    manifest_path = cache / "snapshots" / sid / "manifest.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["npm_record_count_indexed"] = bad_value
    new_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = new_sha
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["index_sha256"] = new_sha
    index_path.write_text(json.dumps(index), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid}), encoding="utf-8")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_RECORD_COUNT_INVALID"
    assert res.dependency_results[0].overall_malicious_status == "error"


@pytest.mark.parametrize("valid_count", [0, 7, 1234])
def test_valid_npm_record_count_indexed_accepted(tmp_path: Path, valid_count: int):
    packages = {"pkg": [_dummy_index_record(i) for i in range(valid_count)]}
    root = _write_index_snapshot(tmp_path, packages, root_name=f"good_count_{valid_count}")
    client = OpenSSFClient(cache_dir=None)
    _, meta, _ = client.load_snapshot(snapshot_path=str(root))
    assert meta.npm_record_count == valid_count
    raw = _write_snapshot(tmp_path / "raw_data", {"osv/malicious/npm/pkg/MAL-2026-9021.json": _mal_record("MAL-2026-9021", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache_good"
    first = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(cache))
    assert first.errors == []
    sid = first.snapshot["snapshot_id"]
    index_path = cache / "snapshots" / sid / "index.json"
    manifest_path = cache / "snapshots" / sid / "manifest.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["packages"] = packages
    index["npm_record_count_indexed"] = valid_count
    index["record_count_scanned"] = valid_count
    index["snapshot"]["npm_record_count"] = valid_count
    new_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = new_sha
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["npm_record_count"] = valid_count
    manifest["index_sha256"] = new_sha
    index_path.write_text(json.dumps(index), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid}), encoding="utf-8")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res.errors == []
    assert res.snapshot["npm_record_count"] == valid_count


def test_reparse_stat_rejected_by_identity_validation(tmp_path: Path):
    fake = _FakeStat(10, mode=stat.S_IFREG | 0o600)
    fake.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    with pytest.raises(OpenSSFClientError) as exc:
        openssf_client._validate_stat_identity(fake, path=tmp_path / "entry", rel="entry", want_dir=False)
    assert exc.value.error_record.code == "OSF_UNSAFE_LOCAL_PATH"


@pytest.mark.parametrize(
    "mutation,expected_code",
    [
        (lambda index, manifest: index.__setitem__("npm_record_count_indexed", 100), "OSF_INDEX_RECORD_COUNT_MISMATCH"),
        (lambda index, manifest: index.__setitem__("record_count_scanned", 0), "OSF_INDEX_RECORD_COUNT_MISMATCH"),
        (lambda index, manifest: (manifest.__setitem__("npm_record_count", 5), index["snapshot"].__setitem__("npm_record_count", 5)), "OSF_INDEX_RECORD_COUNT_MISMATCH"),
        (lambda index, manifest: (index.__setitem__("npm_record_count_indexed", 3), manifest.__setitem__("npm_record_count", 3), index["snapshot"].__setitem__("npm_record_count", 3)), "OSF_INDEX_RECORD_COUNT_MISMATCH"),
    ],
)
def test_inconsistent_record_counts_never_false_no_match(tmp_path: Path, mutation, expected_code):
    packages = {"pkg": [_dummy_index_record(1)]}
    root = _write_index_snapshot(tmp_path, packages, root_name="count_mismatch")
    _rewrite_index_snapshot(root, mutation)
    for snapshot_path in (root / "index.json", root):
        res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snapshot_path), cache_dir=str(tmp_path / "cache"))
        assert res.status == "completed_with_errors"
        assert res.errors and res.errors[0].code == expected_code
        assert res.dependency_results[0].overall_malicious_status == "error"
        assert res.dependency_results[0].match_reason == "invalid_index_schema"
        assert res.counts["not_found_in_snapshot"] == 0


def test_invalid_index_records_excluded_from_npm_record_count_indexed(tmp_path: Path):
    packages = {"pkg": [_dummy_index_record(1), {**_dummy_index_record(2), "_invalid_record": True, "_invalid_reason": "bad json"}]}
    root = _write_index_snapshot(tmp_path, packages, root_name="excluded_invalid")
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.errors == []
    assert res.snapshot["npm_record_count"] == 1
    assert res.dependency_results[0].overall_malicious_status == "not_found_in_snapshot"


def test_validate_index_schema_missing_optional_counts_allowed_and_inconsistent_rejected():
    index = {"index_schema_version": 1, "packages": {}, "snapshot": {"npm_record_count": 0}}
    assert openssf_client.validate_index_schema(index) == []
    index["snapshot"]["npm_record_count"] = 1
    errors = openssf_client.validate_index_schema(index)
    assert errors and errors[0].code == "OSF_INDEX_RECORD_COUNT_MISMATCH"
    index["record_count_scanned"] = 0
    assert any(e.code == "OSF_INDEX_RECORD_COUNT_MISMATCH" for e in openssf_client.validate_index_schema(index))


def _mutate_cached_index(tmp_path: Path, mutate) -> tuple[Path, Path]:
    raw = _write_snapshot(tmp_path / "raw", {"osv/malicious/npm/pkg/MAL-2026-9030.json": _mal_record("MAL-2026-9030", "pkg", ["1.0.0"])})
    cache = tmp_path / "cache"
    first = enrich_dependencies_with_openssf(_parse_result([_dep("pkg", "1.0.0")]), snapshot_path=str(raw), cache_dir=str(cache))
    assert first.errors == []
    sid = first.snapshot["snapshot_id"]
    index_path = cache / "snapshots" / sid / "index.json"
    manifest_path = cache / "snapshots" / sid / "manifest.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mutate(index, manifest)
    new_sha = compute_index_sha256(index)
    index["snapshot"]["index_sha256"] = new_sha
    manifest["index_sha256"] = new_sha
    index_path.write_text(json.dumps(index), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer = tmp_path / "pointer.json"
    pointer.write_text(json.dumps({"snapshot_id": sid}), encoding="utf-8")
    return pointer, cache


def test_cached_index_inconsistent_record_counts_rejected(tmp_path: Path):
    pointer, cache = _mutate_cached_index(tmp_path, lambda index, manifest: index.__setitem__("npm_record_count_indexed", 100))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_RECORD_COUNT_MISMATCH"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


@pytest.mark.parametrize(
    "bad_errors",
    [
        "corrupt-error-entry",
        123,
        {"code": "OSF_TEST", "message": "bad root"},
        [None],
        ["corrupt-error-entry"],
        [{"code": "OSF_TEST"}],
        [{"code": "OSF_TEST", "message": ""}],
        [{"code": "OSF_TEST", "message": "ok", "context": "bad"}],
        [{"code": "OSF_TEST", "message": "ok", "retryable": "yes"}],
        [{"code": "OSF_TEST", "message": "ok", "http_status": "500"}],
    ],
)
def test_malformed_index_errors_never_false_no_match(tmp_path: Path, bad_errors):
    root = _write_index_snapshot(tmp_path, {}, root_name="bad_errors")
    _rewrite_index_snapshot(root, lambda index, manifest: index.__setitem__("errors", bad_errors))
    for snapshot_path in (root / "index.json", root):
        res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snapshot_path), cache_dir=str(tmp_path / "cache"))
        assert res.status == "completed_with_errors"
        assert res.errors and res.errors[0].code in {"OSF_INDEX_ERRORS_INVALID", "OSF_INDEX_ERROR_ENTRY_INVALID"}
        assert res.dependency_results[0].overall_malicious_status == "error"
        assert res.dependency_results[0].match_reason == "invalid_index_schema"
        assert res.counts["not_found_in_snapshot"] == 0


def test_cached_index_malformed_errors_rejected(tmp_path: Path):
    pointer, cache = _mutate_cached_index(tmp_path, lambda index, manifest: index.__setitem__("errors", ["corrupt-error-entry"]))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_ERROR_ENTRY_INVALID"
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_valid_index_errors_preserve_incomplete_index_status(tmp_path: Path):
    root = _write_index_snapshot(tmp_path, {}, root_name="valid_errors")
    entry = {
        "code": "OSF_READ_TIMEOUT",
        "message": "upstream read failed",
        "context": {"source_location": "https://example.invalid"},
        "retryable": True,
        "http_status": None,
        "source_url": None,
        "timestamp": "2026-01-01T00:00:00Z",
    }
    _rewrite_index_snapshot(root, lambda index, manifest: index.__setitem__("errors", [entry]))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert [e.code for e in res.errors] == ["OSF_READ_TIMEOUT"]
    assert res.dependency_results[0].overall_malicious_status == "unknown"
    assert res.dependency_results[0].match_reason == "dataset_processing_incomplete"
    assert res.counts["unknown"] == 1
    assert res.counts["not_found_in_snapshot"] == 0


class _FakeWin32Ctypes:
    def __init__(self, pointer_size: int, last_error: int):
        self.c_void_p = object()
        self._pointer_size = pointer_size
        self._last_error = last_error

    def sizeof(self, _obj) -> int:
        return self._pointer_size

    def get_last_error(self) -> int:
        return self._last_error


def _install_fake_win32(monkeypatch, *, pointer_size: int, last_error: int, handle: Any, is_reparse: bool = False, wrap_error: Exception | None = None):
    create_calls: list[Any] = []
    close_calls: list[Any] = []
    open_osfhandle_calls: list[Any] = []
    fake_kernel32 = types.SimpleNamespace(CloseHandle=lambda h: close_calls.append(h))
    fake_create_file = lambda *args: (create_calls.append(args), handle)[1]
    fake_wintypes = types.SimpleNamespace()
    fake_ctypes = _FakeWin32Ctypes(pointer_size, last_error)
    fake_msvcrt = types.ModuleType("msvcrt")

    def fake_open_osfhandle(*args):
        open_osfhandle_calls.append(args)
        if wrap_error is not None:
            raise wrap_error
        return 42

    fake_msvcrt.open_osfhandle = fake_open_osfhandle
    monkeypatch.setattr(ctypes, "wintypes", fake_wintypes, raising=False)
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(openssf_client, "_win32_create_file", (fake_kernel32, fake_create_file, fake_wintypes, fake_ctypes))
    monkeypatch.setattr(openssf_client, "_is_reparse_path", lambda path: is_reparse)
    return create_calls, close_calls, open_osfhandle_calls


@pytest.mark.parametrize("pointer_size", [4, 8])
@pytest.mark.parametrize("invalid_kind", ["negative_one", "pointer_max", "none"])
@pytest.mark.parametrize(
    "last_error,expected_code",
    [
        (1920, "OSF_UNSAFE_LOCAL_PATH"),
        (4390, "OSF_UNSAFE_LOCAL_PATH"),
        (5, "OSF_READ_ERROR"),
        (2, "OSF_READ_ERROR"),
    ],
)
def test_win32_no_follow_fd_invalid_handle_is_structured_error(tmp_path: Path, monkeypatch, pointer_size: int, invalid_kind: str, last_error: int, expected_code: str):
    handle = -1 if invalid_kind == "negative_one" else ((1 << (pointer_size * 8)) - 1 if invalid_kind == "pointer_max" else None)
    create_calls, close_calls, open_osfhandle_calls = _install_fake_win32(monkeypatch, pointer_size=pointer_size, last_error=last_error, handle=handle)
    with pytest.raises(OpenSSFClientError) as exc:
        openssf_client._win32_no_follow_fd(tmp_path / "entry.json", want_dir=False, rel=None)
    assert exc.value.error_record.code == expected_code
    assert exc.value.error_record.context["winerror"] == last_error
    assert len(create_calls) == 1
    assert open_osfhandle_calls == []
    assert close_calls == []


def test_win32_no_follow_fd_invalid_handle_reparse_fallback(tmp_path: Path, monkeypatch):
    create_calls, close_calls, open_osfhandle_calls = _install_fake_win32(monkeypatch, pointer_size=8, last_error=5, handle=(1 << 64) - 1, is_reparse=True)
    with pytest.raises(OpenSSFClientError) as exc:
        openssf_client._win32_no_follow_fd(tmp_path / "entry.json", want_dir=True, rel=None)
    assert exc.value.error_record.code == "OSF_UNSAFE_LOCAL_PATH"
    assert len(create_calls) == 1
    assert open_osfhandle_calls == []
    assert close_calls == []


def test_win32_no_follow_fd_valid_handle_wrap_failure_closes_handle(tmp_path: Path, monkeypatch):
    handle = 12345
    _create_calls, close_calls, _open_osfhandle_calls = _install_fake_win32(monkeypatch, pointer_size=8, last_error=0, handle=handle, wrap_error=OSError("bad handle"))
    with pytest.raises(OpenSSFClientError) as exc:
        openssf_client._win32_no_follow_fd(tmp_path / "entry.json", want_dir=False, rel=None)
    assert exc.value.error_record.code == "OSF_READ_ERROR"
    assert close_calls == [handle]


@pytest.mark.skipif(os.name != "nt", reason="real CreateFileW failure requires Windows")
def test_win32_no_follow_fd_real_failure_is_structured(tmp_path: Path):
    with pytest.raises(OpenSSFClientError) as exc:
        openssf_client._win32_no_follow_fd(tmp_path / "missing-entry.json", want_dir=False, rel=None)
    assert exc.value.error_record.code == "OSF_READ_ERROR"
    assert exc.value.error_record.context.get("winerror") == 2


def _structured_index_error(code: str, message: str) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "context": {"source_location": "https://example.invalid/record.json"},
        "retryable": False,
        "http_status": None,
        "source_url": None,
        "timestamp": "2026-01-01T00:00:00Z",
    }


@pytest.mark.parametrize(
    "packages,mutate",
    [
        ({}, lambda index, manifest: index.__setitem__("record_count_scanned", 100)),
        ({}, lambda index, manifest: index.__setitem__("record_count_scanned", 1)),
        ({}, lambda index, manifest: (index.__setitem__("errors", [_structured_index_error("OSF_INVALID_JSON", "bad json")]), index.__setitem__("record_count_scanned", 2))),
        (
            {"pkg": [_dummy_index_record(1), {**_dummy_index_record(2), "_invalid_record": True, "_invalid_reason": "OSF_INVALID_JSON"}]},
            lambda index, manifest: (index.__setitem__("errors", [_structured_index_error("OSF_INVALID_JSON", "bad json")]), index.__setitem__("record_count_scanned", 4)),
        ),
    ],
)
def test_excess_record_count_scanned_never_false_no_match(tmp_path: Path, packages, mutate):
    root = _write_index_snapshot(tmp_path, packages, root_name="excess_scan")
    _rewrite_index_snapshot(root, mutate)
    for snapshot_path in (root / "index.json", root):
        res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(snapshot_path), cache_dir=str(tmp_path / "cache"))
        assert res.status == "completed_with_errors"
        assert res.errors and res.errors[0].code == "OSF_INDEX_RECORD_COUNT_MISMATCH"
        assert "exceeds accounted" in res.errors[0].message
        assert res.dependency_results[0].overall_malicious_status == "error"
        assert res.dependency_results[0].match_reason == "invalid_index_schema"
        assert res.counts["not_found_in_snapshot"] == 0


def test_cached_index_excess_record_count_scanned_rejected(tmp_path: Path):
    pointer, cache = _mutate_cached_index(tmp_path, lambda index, manifest: index.__setitem__("record_count_scanned", 100))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(pointer), cache_dir=str(cache))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_INDEX_RECORD_COUNT_MISMATCH"
    assert "exceeds accounted" in res.errors[0].message
    assert res.dependency_results[0].overall_malicious_status == "error"
    assert res.counts["not_found_in_snapshot"] == 0


def test_legitimate_zero_and_matching_record_count_scanned_accepted(tmp_path: Path):
    empty = _write_index_snapshot(tmp_path, {}, root_name="zero_scan")
    empty_res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(empty), cache_dir=str(tmp_path / "cache_zero"))
    assert empty_res.errors == []
    assert empty_res.snapshot["npm_record_count"] == 0
    assert empty_res.dependency_results[0].overall_malicious_status == "not_found_in_snapshot"

    valid = _write_index_snapshot(tmp_path, {"pkg": [_dummy_index_record(1)]}, root_name="valid_scan")
    valid_res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(valid), cache_dir=str(tmp_path / "cache_valid"))
    assert valid_res.errors == []
    assert valid_res.snapshot["npm_record_count"] == 1
    assert valid_res.dependency_results[0].overall_malicious_status == "not_found_in_snapshot"


def test_invalid_index_record_is_accounted_in_record_count_scanned(tmp_path: Path):
    packages = {"pkg": [_dummy_index_record(1), {**_dummy_index_record(2), "_invalid_record": True, "_invalid_reason": "OSF_INVALID_JSON"}]}
    root = _write_index_snapshot(tmp_path, packages, root_name="accounted_invalid")
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    assert index["record_count_scanned"] == 2
    assert index["npm_record_count_indexed"] == 1
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0"), _dep("pkg", "1.0.0"), _dep("pkg", "2.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert not any(e.code.startswith("OSF_INDEX_") for e in res.errors)
    assert res.dependency_results[0].overall_malicious_status == "not_found_in_snapshot"
    assert res.dependency_results[1].overall_malicious_status == "confirmed_malicious"
    assert res.dependency_results[2].overall_malicious_status == "unknown"
    assert res.dependency_results[2].match_reason == "invalid_or_unreadable_record"


def test_structured_processing_error_accounts_for_unplaced_scanned_record(tmp_path: Path):
    root = _write_index_snapshot(tmp_path, {}, root_name="accounted_error")
    _rewrite_index_snapshot(root, lambda index, manifest: (index.__setitem__("errors", [_structured_index_error("OSF_INVALID_JSON", "bad json")]), index.__setitem__("record_count_scanned", 1)))
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(root), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert not any(e.code.startswith("OSF_INDEX_") for e in res.errors)
    assert [e.code for e in res.errors] == ["OSF_INVALID_JSON"]
    assert res.dependency_results[0].overall_malicious_status == "unknown"
    assert res.dependency_results[0].match_reason == "dataset_processing_incomplete"
    assert res.counts["not_found_in_snapshot"] == 0


@pytest.mark.parametrize(
    "unsafe_name",
    [
        "../escape.json",
        "/absolute/escape.json",
        "osv/malicious/npm/../../escape.json",
        "osv\\malicious\\npm\\..\\escape.json",
    ],
)
def test_archive_unsafe_member_paths_rejected(tmp_path: Path, unsafe_name: str):
    data = b"{}"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=unsafe_name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    tar_path = tmp_path / "unsafe.tar.gz"
    tar_path.write_bytes(buf.getvalue())
    client = OpenSSFClient(cache_dir=None)
    with pytest.raises(OpenSSFClientError) as exc:
        list(client._iter_npm_json_members(buf.getvalue()))
    assert exc.value.error_record.code == "OSF_UNSAFE_ARCHIVE_PATH"
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(tar_path), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_UNSAFE_ARCHIVE_PATH"
    assert res.counts["not_found_in_snapshot"] == 0


def test_s4_safe_default_caps():
    assert DEFAULT_MAX_MEMBER_COUNT == 250000
    assert DEFAULT_MAX_ARCHIVE_ENTRIES == 1000000
    assert DEFAULT_MAX_INDEX_BYTES == 512 * 1024 * 1024
    client = OpenSSFClient(cache_dir=None)
    assert client.max_member_count == 250000
    assert client.max_archive_entries == 1000000
    assert client.max_index_bytes == 512 * 1024 * 1024


def test_s4_archive_directories_and_irrelevant_files_do_not_consume_relevant_member_limit(tmp_path: Path):
    records = {f"osv/malicious/npm/pkg{i}/MAL-2025-030{i}.json": _mal_record(f"MAL-2025-030{i}", f"pkg{i}", ["1.0.0"]) for i in range(3)}
    tar_path = tmp_path / "with_dirs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for dirname in ["malicious-packages-sha", "malicious-packages-sha/osv", "malicious-packages-sha/osv/malicious", "malicious-packages-sha/osv/malicious/npm"]:
            info = tarfile.TarInfo(name=dirname + "/")
            info.type = tarfile.DIRTYPE
            tf.addfile(info)
        for i in range(10):
            data = f"unrelated {i}".encode("utf-8")
            info = tarfile.TarInfo(name=f"malicious-packages-sha/README_{i}.txt")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for rel, obj in records.items():
            data = json.dumps(obj).encode("utf-8")
            info = tarfile.TarInfo(name=f"malicious-packages-sha/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"), max_member_count=3, max_archive_entries=100)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("pkg0", "1.0.0")]), snapshot_path=str(tar_path), client=client)
    assert res.status == "completed"
    assert res.errors == []
    assert res.warnings == []
    assert res.counts["confirmed_malicious"] == 1
    index = json.loads(client._index_path(res.snapshot["snapshot_id"]).read_text(encoding="utf-8"))
    assert index["npm_record_count_indexed"] == 3
    assert index["record_count_scanned"] == 3


def test_s4_archive_total_entry_limit_enforced(tmp_path: Path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for dirname in ["root/", "root/osv/"]:
            info = tarfile.TarInfo(name=dirname)
            info.type = tarfile.DIRTYPE
            tf.addfile(info)
        data = b"unrelated"
        info = tarfile.TarInfo(name="root/README.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    client = OpenSSFClient(cache_dir=None, max_member_count=10, max_archive_entries=2)
    with pytest.raises(OpenSSFClientError) as exc:
        list(client._iter_npm_json_members(buf.getvalue()))
    assert exc.value.error_record.code == "OSF_ARCHIVE_TOO_LARGE"
    assert "too many entries" in exc.value.error_record.message
    assert exc.value.error_record.context == {"limit": 2, "entry_count": 3}


@pytest.mark.parametrize("unsafe_dir", ["../escape/", "root/../../escape/"])
def test_s4_archive_unsafe_directory_path_rejected(tmp_path: Path, unsafe_dir: str):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=unsafe_dir)
        info.type = tarfile.DIRTYPE
        tf.addfile(info)
        data = b"{}"
        info = tarfile.TarInfo(name="root/osv/malicious/npm/pkg/MAL-2025-0001.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    client = OpenSSFClient(cache_dir=None)
    with pytest.raises(OpenSSFClientError) as exc:
        list(client._iter_npm_json_members(buf.getvalue()))
    assert exc.value.error_record.code == "OSF_UNSAFE_ARCHIVE_PATH"


def test_s4_compact_canonical_index_fits_unchanged_index_limit(tmp_path: Path):
    payload = {
        "packages": {"pkg": [{"details": "x" * 200} for _ in range(200)]},
        "warnings": [{"code": "OSF_RANGE_ONLY_RECORD", "message": "y" * 100} for _ in range(1000)],
    }
    pretty = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    compact = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    limit = (len(pretty) + len(compact)) // 2
    assert len(compact) <= limit < len(pretty)
    client = OpenSSFClient(cache_dir=str(tmp_path / "cache"))
    path = client._index_path("ref-test")
    client._write_json(path, payload, max_bytes=limit)
    assert path.read_bytes() == compact
    assert client._read_json(path, max_bytes=limit) == payload


@pytest.mark.parametrize(
    "member_type",
    [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE],
)
def test_s4_archive_non_regular_members_rejected(tmp_path: Path, member_type: bytes):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="root/osv/malicious/npm/pkg/link")
        info.type = member_type
        info.linkname = "target"
        info.devmajor = 0
        info.devminor = 0
        info.size = 0
        tf.addfile(info)
    tar_path = tmp_path / "non_regular.tar.gz"
    tar_path.write_bytes(buf.getvalue())
    client = OpenSSFClient(cache_dir=None)
    with pytest.raises(OpenSSFClientError) as exc:
        list(client._iter_npm_json_members(buf.getvalue()))
    assert exc.value.error_record.code == "OSF_UNSAFE_ARCHIVE_ENTRY"
    assert "non-regular" in exc.value.error_record.message
    assert exc.value.error_record.context["member"] == "root/osv/malicious/npm/pkg/link"
    assert isinstance(exc.value.error_record.context["type"], str)
    res = enrich_dependencies_with_openssf(_parse_result([_dep("safe-pkg", "1.0.0")]), snapshot_path=str(tar_path), cache_dir=str(tmp_path / "cache"))
    assert res.status == "completed_with_errors"
    assert res.errors and res.errors[0].code == "OSF_UNSAFE_ARCHIVE_ENTRY"
    assert res.counts["not_found_in_snapshot"] == 0
