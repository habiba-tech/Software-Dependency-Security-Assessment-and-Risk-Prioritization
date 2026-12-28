"""OSV API client and cache for S3.

Uses Python stdlib only. No package installation/execution. No scoring.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import time
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from .osv_models import ErrorRecord


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class HTTPResponseMeta:
    status_code: int
    headers: dict[str, str]
    retrieved_at: str
    response_hash: str
    source_url: str
    raw_response: dict[str, Any] | None


class OSVClientError(Exception):
    def __init__(self, error_record: ErrorRecord):
        super().__init__(error_record.message)
        self.error_record = error_record


class OSVClientConfigurationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


VALID_CACHE_MODES = frozenset({"read_write", "read_only", "off"})
VALID_FRESHNESS_POLICIES = frozenset({"use_cache_within_ttl", "refresh"})


def _is_finite_real(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def validate_client_config(
    *,
    cache_mode: str,
    freshness_policy: str,
    max_retries: int,
    cache_ttl_seconds: int | None,
    backoff_seconds: float,
    timeout_seconds: float,
    batch_size: int | None = None,
    max_pages_per_query: int | None = None,
    max_vuln_details: int | None = None,
) -> None:
    if cache_mode not in VALID_CACHE_MODES:
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_CACHE_MODE",
            f"Unsupported cache_mode {cache_mode!r}; expected one of {sorted(VALID_CACHE_MODES)}",
        )
    if freshness_policy not in VALID_FRESHNESS_POLICIES:
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_FRESHNESS_POLICY",
            f"Unsupported freshness_policy {freshness_policy!r}; expected one of {sorted(VALID_FRESHNESS_POLICIES)}",
        )
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_MAX_RETRIES",
            f"max_retries must be a non-negative integer; got {max_retries!r}",
        )
    if cache_ttl_seconds is not None and (isinstance(cache_ttl_seconds, bool) or not isinstance(cache_ttl_seconds, int) or cache_ttl_seconds <= 0):
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_CACHE_TTL",
            f"cache_ttl_seconds must be None or a positive integer; got {cache_ttl_seconds!r}",
        )
    if not _is_finite_real(backoff_seconds) or backoff_seconds < 0:
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_BACKOFF",
            f"backoff_seconds must be a finite non-negative number; got {backoff_seconds!r}",
        )
    if not _is_finite_real(timeout_seconds) or timeout_seconds <= 0:
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_TIMEOUT",
            f"timeout_seconds must be a finite positive number; got {timeout_seconds!r}",
        )
    if batch_size is not None and (isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0):
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_BATCH_SIZE",
            f"batch_size must be a positive integer; got {batch_size!r}",
        )
    if max_pages_per_query is not None and (isinstance(max_pages_per_query, bool) or not isinstance(max_pages_per_query, int) or max_pages_per_query <= 0):
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_MAX_PAGES_PER_QUERY",
            f"max_pages_per_query must be a positive integer; got {max_pages_per_query!r}",
        )
    if max_vuln_details is not None and (isinstance(max_vuln_details, bool) or not isinstance(max_vuln_details, int) or max_vuln_details < 0):
        raise OSVClientConfigurationError(
            "OSV_CONFIG_INVALID_MAX_VULN_DETAILS",
            f"max_vuln_details must be None or a non-negative integer; got {max_vuln_details!r}",
        )


class OSVClient:
    def __init__(
        self,
        *,
        api_base_url: str = "https://api.osv.dev",
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        backoff_seconds: float = 1.0,
        cache_dir: str | Path | None = ".dep-risk-cache/osv",
        cache_mode: str = "read_write",
        cache_ttl_seconds: int | None = 86400,
        freshness_policy: str = "use_cache_within_ttl",
        offline: bool = False,
        retain_raw_responses: bool = True,
        user_agent: str = "dep-risk-s3/0.1 (+research; stdlib)",
    ) -> None:
        validate_client_config(
            cache_mode=cache_mode,
            freshness_policy=freshness_policy,
            max_retries=max_retries,
            cache_ttl_seconds=cache_ttl_seconds,
            backoff_seconds=backoff_seconds,
            timeout_seconds=timeout_seconds,
        )
        self.api_base_url = api_base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.cache_mode = cache_mode
        self.cache_ttl_seconds = cache_ttl_seconds
        self.freshness_policy = freshness_policy
        self.offline = offline
        self.retain_raw_responses = retain_raw_responses
        self.user_agent = user_agent

    def _now(self) -> str:
        return utc_now_iso()

    def _cache_enabled(self) -> bool:
        return self.cache_mode in {"read_write", "read_only"} and self.cache_dir is not None

    def _cache_write_enabled(self) -> bool:
        return self.cache_mode == "read_write" and self.cache_dir is not None

    def _cache_read_enabled(self) -> bool:
        return self.cache_mode in {"read_write", "read_only"} and self.cache_dir is not None

    def _cache_path_for(self, kind: str, key: str) -> Path:
        assert self.cache_dir is not None
        return self.cache_dir / kind / f"{sha256_hex(key)}.json"

    def _cache_ref(self, path: Path) -> str:
        assert self.cache_dir is not None
        try:
            return path.relative_to(self.cache_dir).as_posix()
        except ValueError:
            return str(path)

    def _resolve_cache_path(self, ref: str) -> Path:
        assert self.cache_dir is not None
        path = Path(ref)
        return path if path.is_absolute() else self.cache_dir / path

    def _detail_snapshot_path(self, vuln_id: str, modified: str | None, response_hash: str) -> Path:
        assert self.cache_dir is not None
        id_digest = sha256_hex(vuln_id)
        mod_part = sha256_hex(modified) if modified else "no_modified"
        return self.cache_dir / "vuln_details" / id_digest / f"{mod_part}_{response_hash[:16]}.json"

    def _detail_latest_index_path(self, vuln_id: str) -> Path:
        assert self.cache_dir is not None
        return self.cache_dir / "vuln_details" / sha256_hex(vuln_id) / "latest.json"

    def _read_json_file(self, path: Path) -> dict[str, Any] | None:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _write_json_file(self, path: Path, data: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _is_expired(self, envelope: dict[str, Any]) -> bool:
        if self.freshness_policy == "refresh":
            return True
        expires_at = envelope.get("expires_at")
        if not expires_at or not isinstance(expires_at, str):
            return False
        try:
            exp = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            return datetime.now(timezone.utc) >= exp
        except Exception:
            return False

    def _stale_reason(self, envelope: dict[str, Any]) -> str:
        if self.freshness_policy == "refresh":
            return "freshness_refresh"
        return "expired_ttl"

    def _expires_at(self) -> str | None:
        if self.cache_ttl_seconds is None:
            return None
        ts = datetime.now(timezone.utc).timestamp() + self.cache_ttl_seconds
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def _make_error(self, code: str, message: str, *, context: dict[str, Any] | None = None, retryable: bool = False, http_status: int | None = None, source_url: str | None = None) -> ErrorRecord:
        return ErrorRecord(code=code, message=message, context=context or {}, retryable=retryable, http_status=http_status, source_url=source_url, timestamp=self._now())

    def _sleep_backoff(self, attempt: int, retry_after: str | None = None) -> None:
        delay = None
        if retry_after:
            try:
                delay = float(retry_after)
            except Exception:
                delay = None
        if delay is None:
            delay = self.backoff_seconds * (2 ** attempt) + random.uniform(0, 0.1)
        time.sleep(min(max(delay, 0.0), 30.0))

    def _request_json(self, method: str, url: str, payload: dict[str, Any] | None = None, *, timeout_seconds: float | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        body = None
        headers = {"Accept": "application/json", "User-Agent": self.user_agent}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        last_error: ErrorRecord | None = None
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        for attempt in range(self.max_retries + 1):
            req = urlrequest.Request(url, data=body, headers=headers, method=method)
            try:
                with urlrequest.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
                    status = getattr(resp, "status", 200)
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if status != 200:
                    raise OSVClientError(self._make_error("OSV_HTTP_ERROR", f"OSV HTTP error {status}", context={"method": method, "status": status, "expected_status": 200, "body_preview": raw[:500].decode('utf-8', errors='replace')}, retryable=False, http_status=status, source_url=url))
            except urlerror.HTTPError as exc:
                raw = exc.read() if hasattr(exc, "read") else b""
                status = int(getattr(exc, "code", 0) or 0)
                resp_headers = {k.lower(): v for k, v in getattr(exc, "headers", {}).items()} if getattr(exc, "headers", None) else {}
                if status == 413:
                    raise OSVClientError(self._make_error("OSV_PAYLOAD_TOO_LARGE", "OSV request payload too large (HTTP 413); do not retry identical oversized request", context={"method": method, "status": status}, retryable=False, http_status=status, source_url=url))
                if status == 400:
                    raise OSVClientError(self._make_error("OSV_HTTP_ERROR", f"OSV HTTP error {status}", context={"method": method, "status": status, "body_preview": raw[:500].decode('utf-8', errors='replace')}, retryable=False, http_status=status, source_url=url))
                retryable = status in {429, 500, 502, 503, 504}
                last_error = self._make_error("OSV_HTTP_ERROR", f"OSV HTTP error {status}", context={"method": method, "status": status, "body_preview": raw[:500].decode('utf-8', errors='replace')}, retryable=retryable, http_status=status, source_url=url)
                if retryable and attempt < self.max_retries:
                    self._sleep_backoff(attempt, resp_headers.get("retry-after"))
                    continue
                raise OSVClientError(last_error)
            except (urlerror.URLError, TimeoutError, OSError) as exc:
                last_error = self._make_error("OSV_NETWORK_ERROR", f"OSV network/timeout error: {exc}", context={"method": method, "error_type": type(exc).__name__}, retryable=True, source_url=url)
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise OSVClientError(last_error)

            response_hash = sha256_hex(raw)
            envelope_meta = {
                "status_code": status,
                "headers": {k: v for k, v in resp_headers.items() if k in {"content-type", "etag", "date", "retry-after"}},
                "retrieved_at": self._now(),
                "response_hash": f"sha256:{response_hash}",
                "source_url": url,
            }
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise OSVClientError(self._make_error("OSV_INVALID_JSON", f"OSV returned invalid JSON: {exc}", context={"status": status, "body_preview": raw[:500].decode('utf-8', errors='replace')}, retryable=False, http_status=status, source_url=url))
            if not isinstance(parsed, dict):
                raise OSVClientError(self._make_error("OSV_INVALID_RESPONSE", "OSV response JSON root must be an object", context={"status": status, "type": type(parsed).__name__}, retryable=False, http_status=status, source_url=url))
            envelope_meta["raw_response"] = parsed if self.retain_raw_responses else None
            return parsed, envelope_meta

        assert last_error is not None
        raise OSVClientError(last_error)

    def _cache_get_query(self, cache_key: str) -> dict[str, Any] | None:
        if not self._cache_read_enabled():
            return None
        path = self._cache_path_for("querybatch", cache_key)
        envelope = self._read_json_file(path)
        if not envelope:
            return None
        ref = self._cache_ref(path)
        if envelope.get("raw_response_retained") is False or envelope.get("response") is None:
            return {"_raw_not_retained": True, "envelope": envelope, "path": ref}
        if self._is_expired(envelope):
            return {"_expired": True, "stale_reason": self._stale_reason(envelope), "envelope": envelope, "path": ref}
        return {"_expired": False, "envelope": envelope, "path": ref}

    def _cache_put_query(self, cache_key: str, envelope: dict[str, Any]) -> str | None:
        if not self._cache_write_enabled():
            return None
        path = self._cache_path_for("querybatch", cache_key)
        self._write_json_file(path, envelope)
        return self._cache_ref(path)

    def querybatch(self, queries: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Return (response_json, meta, cache_info)."""
        request_payload = {"queries": queries}
        cache_key = canonical_json({"url": f"{self.api_base_url}/v1/querybatch", "body": request_payload})
        cache_info: dict[str, Any] = {"cache_key": sha256_hex(cache_key), "cache_hit": False, "cache_stale": False, "cache_path": None}
        cached = self._cache_get_query(cache_key)
        if cached and cached.get("_raw_not_retained"):
            cache_info["cache_path"] = cached.get("path")
            cache_info["raw_response_retained"] = False
            if self.offline:
                raise OSVClientError(self._make_error("OSV_OFFLINE_CACHE_MISS", "Offline mode enabled and cached querybatch response has no retained raw body", context={"query_count": len(queries), "raw_response_retained": False}, retryable=False, source_url=f"{self.api_base_url}/v1/querybatch"))
        elif cached and not cached.get("_expired"):
            env = cached["envelope"]
            cache_info.update({"cache_hit": True, "cache_path": cached.get("path"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "raw_response_retained": True})
            return env["response"], {"status_code": env.get("status_code"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "source_url": env.get("source_url"), "raw_response": env.get("response")}, cache_info
        elif cached and cached.get("_expired"):
            cache_info["cache_stale"] = True
            cache_info["cache_path"] = cached.get("path")
            cache_info["stale_reason"] = cached.get("stale_reason")
            if self.offline:
                env = cached["envelope"]
                cache_info.update({"cache_hit": True, "stale_used": True, "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "raw_response_retained": True})
                return env["response"], {"status_code": env.get("status_code"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "source_url": env.get("source_url"), "raw_response": env.get("response")}, cache_info
        if self.offline:
            raise OSVClientError(self._make_error("OSV_OFFLINE_CACHE_MISS", "Offline mode enabled and no cached querybatch response is available", context={"query_count": len(queries)}, retryable=False, source_url=f"{self.api_base_url}/v1/querybatch"))

        response, meta = self._request_json("POST", f"{self.api_base_url}/v1/querybatch", request_payload)
        envelope = {
            "cache_schema_version": 1,
            "kind": "querybatch",
            "key": sha256_hex(cache_key),
            "source_url": meta["source_url"],
            "request": request_payload,
            "requested_at": meta["retrieved_at"],
            "retrieved_at": meta["retrieved_at"],
            "expires_at": self._expires_at(),
            "status_code": meta["status_code"],
            "response_hash": meta["response_hash"],
            "response": response if self.retain_raw_responses else None,
            "raw_response_retained": self.retain_raw_responses,
            "parsed_ok": True,
            "error": None,
        }
        path = self._cache_put_query(cache_key, envelope)
        cache_info.update({"cache_path": path, "retrieved_at": meta.get("retrieved_at"), "response_hash": meta.get("response_hash"), "raw_response_retained": self.retain_raw_responses})
        return response, meta, cache_info

    def _cache_get_detail(self, vuln_id: str, expected_modified: str | None) -> dict[str, Any] | None:
        if not self._cache_read_enabled():
            return None
        latest_path = self._detail_latest_index_path(vuln_id)
        latest = self._read_json_file(latest_path)
        if not latest:
            return None
        ref = str(latest.get("snapshot_ref") or latest.get("snapshot_path", ""))
        if not ref:
            return None
        snapshot_path = self._resolve_cache_path(ref)
        if not snapshot_path.exists():
            return None
        envelope = self._read_json_file(snapshot_path)
        if not envelope:
            return None
        path_ref = self._cache_ref(snapshot_path)
        if envelope.get("raw_response_retained") is False or envelope.get("response") is None:
            return {"_raw_not_retained": True, "envelope": envelope, "path": path_ref, "latest": latest}
        if self._is_expired(envelope):
            return {"_expired": True, "stale_reason": self._stale_reason(envelope), "envelope": envelope, "path": path_ref, "latest": latest}
        cached_modified = envelope.get("detail_modified")
        if expected_modified is not None and cached_modified is not None:
            if str(expected_modified) != str(cached_modified):
                return {"_stale_modified": True, "stale_reason": "modified_mismatch", "envelope": envelope, "path": path_ref, "latest": latest}
            return {"_expired": False, "_stale_modified": False, "envelope": envelope, "path": path_ref, "latest": latest}
        return {"_stale_modified": True, "stale_reason": "unverifiable_modified", "envelope": envelope, "path": path_ref, "latest": latest}

    def _cache_put_detail(self, vuln_id: str, expected_modified: str | None, envelope: dict[str, Any]) -> str | None:
        if not self._cache_write_enabled():
            return None
        response_hash = str(envelope.get("response_hash", "sha256:")) .replace("sha256:", "")
        snapshot_path = self._detail_snapshot_path(vuln_id, envelope.get("detail_modified"), response_hash or "none")
        self._write_json_file(snapshot_path, envelope)
        latest_path = self._detail_latest_index_path(vuln_id)
        ref = self._cache_ref(snapshot_path)
        self._write_json_file(latest_path, {
            "cache_schema_version": 1,
            "kind": "vuln_detail_latest",
            "vuln_id": vuln_id,
            "snapshot_path": ref,
            "snapshot_ref": ref,
            "detail_modified": envelope.get("detail_modified"),
            "querybatch_modified": expected_modified,
            "retrieved_at": envelope.get("retrieved_at"),
            "response_hash": envelope.get("response_hash"),
        })
        return ref

    def get_vuln(self, vuln_id: str, *, expected_modified: str | None = None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Return (response_json, meta, cache_info)."""
        cache_info: dict[str, Any] = {"cache_key": sha256_hex(vuln_id), "cache_hit": False, "cache_stale": False, "stale_used": False, "stale_reason": None, "cache_path": None, "expected_modified": expected_modified}
        cached = self._cache_get_detail(vuln_id, expected_modified)
        if cached and cached.get("_raw_not_retained"):
            cache_info["cache_path"] = cached.get("path")
            cache_info["raw_response_retained"] = False
            if self.offline:
                raise OSVClientError(self._make_error("OSV_OFFLINE_CACHE_MISS", "Offline mode enabled and cached vulnerability detail has no retained raw body", context={"vuln_id": vuln_id, "raw_response_retained": False}, retryable=False, source_url=f"{self.api_base_url}/v1/vulns/{urlparse.quote(vuln_id, safe='')}"))
        elif cached and not cached.get("_expired") and not cached.get("_stale_modified"):
            env = cached["envelope"]
            cache_info.update({"cache_hit": True, "cache_path": cached.get("path"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "cached_detail_modified": env.get("detail_modified"), "raw_response_retained": True})
            return env["response"], {"status_code": env.get("status_code"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "source_url": env.get("source_url"), "raw_response": env.get("response")}, cache_info
        elif cached and (cached.get("_expired") or cached.get("_stale_modified")):
            stale_reason = cached.get("stale_reason") or ("expired_ttl" if cached.get("_expired") else "modified_mismatch")
            cache_info["cache_stale"] = True
            cache_info["cache_path"] = cached.get("path")
            cache_info["stale_reason"] = stale_reason
            reuse_unverifiable = cached.get("_stale_modified") and not cached.get("_expired") and stale_reason == "unverifiable_modified"
            if self.offline or reuse_unverifiable:
                env = cached["envelope"]
                cache_info.update({"cache_hit": True, "stale_used": True, "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "cached_detail_modified": env.get("detail_modified"), "raw_response_retained": True})
                return env["response"], {"status_code": env.get("status_code"), "retrieved_at": env.get("retrieved_at"), "response_hash": env.get("response_hash"), "source_url": env.get("source_url"), "raw_response": env.get("response")}, cache_info
        if self.offline:
            raise OSVClientError(self._make_error("OSV_OFFLINE_CACHE_MISS", "Offline mode enabled and no cached vulnerability detail is available", context={"vuln_id": vuln_id}, retryable=False, source_url=f"{self.api_base_url}/v1/vulns/{urlparse.quote(vuln_id, safe='')}"))

        url = f"{self.api_base_url}/v1/vulns/{urlparse.quote(vuln_id, safe='')}"
        response, meta = self._request_json("GET", url)
        detail_modified = response.get("modified") if isinstance(response.get("modified"), str) else None
        envelope = {
            "cache_schema_version": 1,
            "kind": "vuln_detail",
            "key": sha256_hex(vuln_id),
            "vuln_id": vuln_id,
            "querybatch_modified": expected_modified,
            "detail_modified": detail_modified,
            "source_url": meta["source_url"],
            "request": {"method": "GET", "url": url},
            "requested_at": meta["retrieved_at"],
            "retrieved_at": meta["retrieved_at"],
            "expires_at": self._expires_at(),
            "status_code": meta["status_code"],
            "response_hash": meta["response_hash"],
            "response": response if self.retain_raw_responses else None,
            "raw_response_retained": self.retain_raw_responses,
            "parsed_ok": True,
            "error": None,
        }
        path = self._cache_put_detail(vuln_id, expected_modified, envelope)
        cache_info.update({"cache_path": path, "retrieved_at": meta.get("retrieved_at"), "response_hash": meta.get("response_hash"), "cached_detail_modified": detail_modified, "raw_response_retained": self.retain_raw_responses})
        return response, meta, cache_info
