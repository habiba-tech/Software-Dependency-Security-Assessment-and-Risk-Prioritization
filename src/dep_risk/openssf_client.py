"""OpenSSF malicious-packages dataset client/cache for S4.

Metadata-only. Stdlib only. No package install/execution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import errno
import json
import math
import os
from pathlib import Path
import re
import stat
import tarfile
import time
from typing import Any, Iterator
from urllib import error as urlerror
from urllib import request as urlrequest

DEFAULT_CACHE_DIR = ".dep-risk-cache/openssf"
OFFICIAL_REPO = "https://github.com/ossf/malicious-packages"
OFFICIAL_CODELOAD = "https://codeload.github.com/ossf/malicious-packages/tar.gz"
DEFAULT_MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_MEMBER_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_MEMBER_COUNT = 250000
DEFAULT_MAX_ARCHIVE_ENTRIES = 1000000
DEFAULT_MAX_INDEX_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_LOCAL_DIRECTORIES = 20000
DEFAULT_MAX_LOCAL_DEPTH = 32
MAX_MAX_RETRIES = 10
MAX_INDEX_SCHEMA_ERRORS = 50
INDEX_SCHEMA_VERSION = 1
SUPPORTED_INDEX_SCHEMA_VERSIONS = frozenset({INDEX_SCHEMA_VERSION})
VALID_CACHE_MODES = frozenset({"read_write", "read_only"})
VALID_SOURCE_KINDS = frozenset({"local_path", "local_archive", "local_index", "downloaded_archive", "cached"})
COMMIT_SHA_PROVENANCE_REQUESTED_UNVERIFIED = "requested_pinned_sha_not_independently_resolved"
_HTTP_ERROR_PREVIEW_BYTES = 300
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_NPM_RECORD_PREFIXES = ("osv/malicious/npm/", "osv/withdrawn/npm/")
_METADATA_STR_FIELDS = ("source_repo", "snapshot_id", "source_kind", "source_location", "license")
_METADATA_OPTIONAL_STR_FIELDS = ("snapshot_ref_requested", "resolved_commit_sha", "retrieved_at", "commit_sha_provenance")
_METADATA_COMPARE_FIELDS = (
    "source_repo",
    "snapshot_ref_requested",
    "resolved_commit_sha",
    "commit_sha_provenance",
    "snapshot_id",
    "retrieved_at",
    "source_kind",
    "source_location",
    "archive_sha256",
    "index_sha256",
    "npm_record_count",
    "license",
    "archive_retained",
)


class OpenSSFClientConfigurationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _is_finite_real(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def validate_client_config(
    *,
    cache_mode: str,
    offline: bool,
    timeout_seconds: float,
    max_retries: int,
    backoff_seconds: float,
    retain_raw_snapshot: bool,
    user_agent: str,
    max_download_bytes: int,
    max_archive_uncompressed_bytes: int,
    max_member_bytes: int,
    max_member_count: int,
    max_archive_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
    max_index_bytes: int = DEFAULT_MAX_INDEX_BYTES,
    max_local_directories: int = DEFAULT_MAX_LOCAL_DIRECTORIES,
    max_local_depth: int = DEFAULT_MAX_LOCAL_DEPTH,
) -> None:
    if not isinstance(cache_mode, str) or cache_mode not in VALID_CACHE_MODES:
        raise OpenSSFClientConfigurationError(
            "OSF_CONFIG_INVALID_CACHE_MODE",
            f"Unsupported cache_mode {cache_mode!r}; expected one of {sorted(VALID_CACHE_MODES)}",
        )
    if not isinstance(offline, bool):
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_OFFLINE", "offline must be a boolean")
    if not _is_finite_real(timeout_seconds) or timeout_seconds <= 0:
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_TIMEOUT", "timeout_seconds must be a finite positive number")
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0 or max_retries > MAX_MAX_RETRIES:
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_MAX_RETRIES", f"max_retries must be an integer between 0 and {MAX_MAX_RETRIES}")
    if not _is_finite_real(backoff_seconds) or backoff_seconds < 0:
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_BACKOFF", "backoff_seconds must be a finite non-negative number")
    if not isinstance(retain_raw_snapshot, bool):
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_RETAIN_RAW_SNAPSHOT", "retain_raw_snapshot must be a boolean")
    if not isinstance(user_agent, str) or not user_agent.strip():
        raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_USER_AGENT", "user_agent must be a non-empty string")
    for name, value in (
        ("max_download_bytes", max_download_bytes),
        ("max_archive_uncompressed_bytes", max_archive_uncompressed_bytes),
        ("max_member_bytes", max_member_bytes),
        ("max_member_count", max_member_count),
        ("max_archive_entries", max_archive_entries),
        ("max_index_bytes", max_index_bytes),
        ("max_local_directories", max_local_directories),
        ("max_local_depth", max_local_depth),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise OpenSSFClientConfigurationError(
                f"OSF_CONFIG_INVALID_{name.upper()}",
                f"{name} must be a positive integer",
            )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_WIN32_GENERIC_READ = 0x80000000
_WIN32_FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
_WIN32_OPEN_EXISTING = 3
_WIN32_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_WIN32_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_WIN32_REPARSE_ERRORS = frozenset({1920, 4390})
_win32_create_file: Any = None


def _local_size_error_code(rel: str | None) -> str:
    if rel in {"index.json", "manifest.json"}:
        return "OSF_INDEX_TOO_LARGE"
    return "OSF_ARCHIVE_TOO_LARGE"


def _local_error(code: str, message: str, *, path: Path, rel: str | None = None, **context: Any) -> OpenSSFClientError:
    ctx: dict[str, Any] = {"path": str(path)}
    if rel is not None:
        ctx["rel"] = rel
    ctx.update(context)
    return OpenSSFClientError(ErrorRecord(code=code, message=message, context=ctx, timestamp=utc_now_iso()))


def _identity_from_stat(st: Any, *, path: Path, rel: str | None) -> tuple[int, int]:
    dev = getattr(st, "st_dev", None)
    ino = getattr(st, "st_ino", None)
    if isinstance(dev, bool) or isinstance(ino, bool) or not isinstance(dev, int) or not isinstance(ino, int):
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Local snapshot entry lacks verifiable device/inode identity", path=path, rel=rel)
    return dev, ino


def _is_reparse_path(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _validate_stat_identity(
    st: Any,
    *,
    path: Path,
    rel: str | None,
    want_dir: bool,
    expected: tuple[int, int] | None = None,
    max_bytes: int | None = None,
    expected_size: int | None = None,
) -> tuple[int, int]:
    mode = getattr(st, "st_mode", 0)
    reparse = bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
    if stat.S_ISLNK(mode) or reparse:
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Local snapshot path is a symlink or reparse point", path=path, rel=rel)
    if want_dir and not stat.S_ISDIR(mode):
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Local snapshot directory is not a regular directory", path=path, rel=rel)
    if not want_dir and not stat.S_ISREG(mode):
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Local snapshot entry is not a regular file", path=path, rel=rel)
    identity = _identity_from_stat(st, path=path, rel=rel)
    if expected is not None and identity != expected:
        raise _local_error(
            "OSF_FILE_CHANGED_DURING_SCAN",
            "Local snapshot entry identity changed after validation",
            path=path,
            rel=rel,
            expected_dev=expected[0],
            expected_ino=expected[1],
            actual_dev=identity[0],
            actual_ino=identity[1],
        )
    if max_bytes is not None and st.st_size > max_bytes:
        raise _local_error(_local_size_error_code(rel), "File exceeds size limit", path=path, rel=rel, size=st.st_size, limit_bytes=max_bytes)
    if expected_size is not None and st.st_size != expected_size:
        raise _local_error("OSF_FILE_CHANGED_DURING_SCAN", "Local snapshot file changed while being read", path=path, rel=rel, size_before=expected_size, actual_size=st.st_size)
    return identity


def _map_local_open_error(exc: OSError, *, path: Path, rel: str | None) -> str:
    code = getattr(exc, "errno", None)
    winerror = getattr(exc, "winerror", None)
    if code in {errno.ELOOP, errno.EMLINK} or winerror in _WIN32_REPARSE_ERRORS:
        return "OSF_UNSAFE_LOCAL_PATH"
    if code == errno.ENOENT:
        return "OSF_FILE_CHANGED_DURING_SCAN"
    return "OSF_READ_ERROR"


def _win32_no_follow_fd(path: Path, *, want_dir: bool, rel: str | None) -> int:
    global _win32_create_file
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes
    except Exception as exc:
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Safe non-following local file open is unsupported on this platform", path=path, rel=rel) from exc
    if _win32_create_file is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create_file.restype = wintypes.HANDLE
        _win32_create_file = (kernel32, create_file, wintypes, ctypes)
    kernel32, create_file, wintypes, ctypes = _win32_create_file
    invalid_handle = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
    flags = _WIN32_FILE_FLAG_OPEN_REPARSE_POINT | _WIN32_FILE_FLAG_BACKUP_SEMANTICS
    handle = create_file(str(path), _WIN32_GENERIC_READ, _WIN32_FILE_SHARE_ALL, None, _WIN32_OPEN_EXISTING, flags, None)
    if handle is None or handle == -1 or handle == invalid_handle:
        err = ctypes.get_last_error()
        if err in _WIN32_REPARSE_ERRORS or _is_reparse_path(path):
            raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Local snapshot path is a symlink or reparse point", path=path, rel=rel, winerror=err)
        raise _local_error("OSF_READ_ERROR", "Failed to open local snapshot entry", path=path, rel=rel, want_dir=want_dir, winerror=err)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except Exception as exc:
        kernel32.CloseHandle(handle)
        raise _local_error("OSF_READ_ERROR", "Failed to wrap local snapshot handle", path=path, rel=rel) from exc


def _posix_open_flags(*, want_dir: bool) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    if want_dir:
        flags |= getattr(os, "O_DIRECTORY", 0)
    else:
        flags |= getattr(os, "O_NONBLOCK", 0)
    return flags


def _open_no_follow_fd(path: Path, *, want_dir: bool, rel: str | None) -> int:
    if os.name == "nt":
        return _win32_no_follow_fd(path, want_dir=want_dir, rel=rel)
    if not hasattr(os, "O_NOFOLLOW"):
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Safe non-following local file open is unsupported on this platform", path=path, rel=rel)
    try:
        return os.open(str(path), _posix_open_flags(want_dir=want_dir))
    except OSError as exc:
        raise _local_error(_map_local_open_error(exc, path=path, rel=rel), "Failed to open local snapshot entry", path=path, rel=rel, want_dir=want_dir, error=str(exc)) from exc


def _open_posix_relative_fd(name: str, dir_fd: int, *, want_dir: bool, path: Path, rel: str | None) -> int:
    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise _local_error("OSF_UNSAFE_LOCAL_PATH", "Safe directory-relative local file open is unsupported on this platform", path=path, rel=rel)
    try:
        return os.open(name, _posix_open_flags(want_dir=want_dir), dir_fd=dir_fd)
    except OSError as exc:
        raise _local_error(_map_local_open_error(exc, path=path, rel=rel), "Failed to open local snapshot entry", path=path, rel=rel, want_dir=want_dir, error=str(exc)) from exc


def _iter_bounded_file_chunks_from_file(f: Any, max_bytes: int, *, path: Path, rel: str | None) -> Iterator[bytes]:
    try:
        size_before = os.fstat(f.fileno()).st_size
    except OSError as exc:
        raise _local_error("OSF_READ_ERROR", "Failed to stat local snapshot file", path=path, rel=rel, error=str(exc)) from exc
    if size_before > max_bytes:
        raise _local_error(_local_size_error_code(rel), "File exceeds size limit", path=path, rel=rel, size=size_before, limit_bytes=max_bytes)
    total = 0
    while True:
        to_read = min(1024 * 1024, max_bytes + 1 - total)
        try:
            chunk = f.read(to_read)
        except OSError as exc:
            raise _local_error("OSF_READ_ERROR", "Failed to read local snapshot file", path=path, rel=rel, error=str(exc)) from exc
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _local_error(_local_size_error_code(rel), "File exceeds size limit", path=path, rel=rel, size=total, limit_bytes=max_bytes)
        yield chunk
    try:
        size_after = os.fstat(f.fileno()).st_size
    except OSError as exc:
        raise _local_error("OSF_READ_ERROR", "Failed to stat local snapshot file after read", path=path, rel=rel, error=str(exc)) from exc
    if size_after != size_before or total != size_before:
        raise _local_error("OSF_FILE_CHANGED_DURING_SCAN", "Local snapshot file changed while being read", path=path, rel=rel, size_before=size_before, size_after=size_after, bytes_read=total)


def _iter_bounded_file_chunks(path: Path, max_bytes: int, *, rel: str | None = None) -> Iterator[bytes]:
    fd = _open_no_follow_fd(path, want_dir=False, rel=rel)
    with os.fdopen(fd, "rb") as f:
        yield from _iter_bounded_file_chunks_from_file(f, max_bytes, path=path, rel=rel)


def _read_bounded_bytes(path: Path, max_bytes: int, *, rel: str | None = None) -> bytes:
    return b"".join(_iter_bounded_file_chunks(path, max_bytes, rel=rel))


def _parse_json_dict(data: bytes, path: Path, *, rel: str | None = None) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise _local_error("OSF_INVALID_JSON", f"Invalid JSON file: {path}", path=path, rel=rel, error=str(exc)) from exc
    if not isinstance(obj, dict):
        raise _local_error("OSF_INVALID_FORMAT", "JSON root must be object", path=path, rel=rel)
    return obj


def _sha256_bounded_file(path: Path, max_bytes: int, *, rel: str | None = None) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    for chunk in _iter_bounded_file_chunks(path, max_bytes, rel=rel):
        h.update(chunk)
        total += len(chunk)
    return h.hexdigest(), total


def sha256_file(path: Path, *, max_bytes: int | None = None) -> str:
    if max_bytes is not None:
        return _sha256_bounded_file(path, max_bytes)[0]
    fd = _open_no_follow_fd(path, want_dir=False, rel=None)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


def compute_index_sha256(index: dict[str, Any]) -> str:
    hashable = _jsonable(dict(index))
    if isinstance(hashable.get("snapshot"), dict):
        hashable["snapshot"]["index_sha256"] = None
    return f"sha256:{sha256_bytes(canonical_json(hashable).encode('utf-8'))}"


def validate_snapshot_ref(ref: str) -> str:
    if not isinstance(ref, str) or not _COMMIT_SHA_RE.fullmatch(ref.strip()):
        raise ValueError("snapshot_ref must be a 40-character git commit SHA")
    return ref.strip().lower()


def _normalize_npm_record_path(rel: str) -> str | None:
    rel = rel.replace("\\", "/")
    positions = [(rel.find(prefix), prefix) for prefix in _NPM_RECORD_PREFIXES]
    found = [(pos, prefix) for pos, prefix in positions if pos != -1]
    if not found:
        return None
    pos, prefix = min(found, key=lambda item: item[0])
    return rel[pos:]


def _is_withdrawn_source_path(source_path: str) -> bool:
    return source_path.replace("\\", "/").startswith("osv/withdrawn/npm/")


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


class OpenSSFClientError(Exception):
    def __init__(self, error_record: ErrorRecord):
        super().__init__(error_record.message)
        self.error_record = error_record


@dataclass(frozen=True)
class _LocalDirRef:
    name: str
    dev: int
    ino: int


@dataclass(frozen=True)
class _LocalFileRef:
    path: Path
    root: Path
    rel: str
    name: str
    size: int
    limit: int
    dev: int
    ino: int
    dirs: tuple[_LocalDirRef, ...]


def _actual_indexed_npm_record_count(index: dict[str, Any]) -> int:
    packages = index.get("packages")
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


def _invalid_index_record_count(index: dict[str, Any]) -> int:
    packages = index.get("packages")
    if not isinstance(packages, dict):
        return 0
    count = 0
    for records in packages.values():
        if not isinstance(records, list):
            continue
        for rec in records:
            if isinstance(rec, dict) and rec.get("_invalid_record") is True:
                count += 1
    return count


def _non_negative_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _index_count_type_errors(index: dict[str, Any], *, source_location: str | None, snapshot_id: str | None = None) -> list[ErrorRecord]:
    base_context = {"source_location": source_location, "snapshot_id": snapshot_id}
    errors: list[ErrorRecord] = []
    for field in ("npm_record_count_indexed", "record_count_scanned"):
        if field in index and not _non_negative_int(index[field]):
            errors.append(
                ErrorRecord(
                    code="OSF_INDEX_RECORD_COUNT_INVALID",
                    message=f"OpenSSF index {field} must be a non-negative integer",
                    context={**base_context, "field": field, "actual_type": type(index[field]).__name__},
                    timestamp=utc_now_iso(),
                )
            )
    return errors


def _index_count_consistency_errors(index: dict[str, Any], *, source_location: str | None, snapshot_id: str | None = None) -> list[ErrorRecord]:
    base_context = {"source_location": source_location, "snapshot_id": snapshot_id}
    errors: list[ErrorRecord] = []
    actual = _actual_indexed_npm_record_count(index)
    invalid_records = _invalid_index_record_count(index)
    error_entries = len(index["errors"]) if isinstance(index.get("errors"), list) else 0
    accounted_minimum = actual + invalid_records
    accounted_maximum = accounted_minimum + error_entries
    context = {**base_context, "actual_indexed_records": actual, "invalid_index_records": invalid_records, "index_error_entries": error_entries}
    declared = index.get("npm_record_count_indexed") if _non_negative_int(index.get("npm_record_count_indexed")) else None
    scanned = index.get("record_count_scanned") if _non_negative_int(index.get("record_count_scanned")) else None
    snapshot = index.get("snapshot")
    manifest = snapshot.get("npm_record_count") if isinstance(snapshot, dict) and _non_negative_int(snapshot.get("npm_record_count")) else None
    if declared is not None and declared != actual:
        errors.append(
            ErrorRecord(
                code="OSF_INDEX_RECORD_COUNT_MISMATCH",
                message="OpenSSF index npm_record_count_indexed does not match indexed npm records",
                context={**context, "declared_indexed": declared},
                timestamp=utc_now_iso(),
            )
        )
    if manifest is not None and manifest != actual:
        errors.append(
            ErrorRecord(
                code="OSF_INDEX_RECORD_COUNT_MISMATCH",
                message="OpenSSF snapshot metadata npm_record_count does not match indexed npm records",
                context={**context, "declared_manifest": manifest},
                timestamp=utc_now_iso(),
            )
        )
    if declared is not None and manifest is not None and declared != manifest:
        errors.append(
            ErrorRecord(
                code="OSF_INDEX_RECORD_COUNT_MISMATCH",
                message="OpenSSF index and manifest npm record counts disagree",
                context={**context, "declared_indexed": declared, "declared_manifest": manifest},
                timestamp=utc_now_iso(),
            )
        )
    expected_minimum = max([accounted_minimum, declared if declared is not None else 0, manifest if manifest is not None else 0])
    if scanned is not None and scanned < expected_minimum:
        errors.append(
            ErrorRecord(
                code="OSF_INDEX_RECORD_COUNT_MISMATCH",
                message="OpenSSF index record_count_scanned is smaller than accounted npm records",
                context={**context, "record_count_scanned": scanned, "expected_minimum": expected_minimum},
                timestamp=utc_now_iso(),
            )
        )
    if scanned is not None and scanned > accounted_maximum:
        errors.append(
            ErrorRecord(
                code="OSF_INDEX_RECORD_COUNT_MISMATCH",
                message="OpenSSF index record_count_scanned exceeds accounted npm records",
                context={**context, "record_count_scanned": scanned, "accounted_maximum": accounted_maximum},
                timestamp=utc_now_iso(),
            )
        )
    return errors


def _index_errors_field_errors(index: dict[str, Any], *, source_location: str | None, snapshot_id: str | None = None) -> list[ErrorRecord]:
    if "errors" not in index:
        return []
    value = index["errors"]
    base_context = {"source_location": source_location, "snapshot_id": snapshot_id}
    if not isinstance(value, list):
        return [
            ErrorRecord(
                code="OSF_INDEX_ERRORS_INVALID",
                message="OpenSSF index 'errors' must be a list of structured error objects",
                context={**base_context, "actual_type": type(value).__name__},
                timestamp=utc_now_iso(),
            )
        ]
    errors: list[ErrorRecord] = []
    for idx, entry in enumerate(value):
        loc = {**base_context, "error_index": idx}
        if not isinstance(entry, dict):
            errors.append(
                ErrorRecord(
                    code="OSF_INDEX_ERROR_ENTRY_INVALID",
                    message="OpenSSF index error entry must be an object",
                    context={**loc, "actual_type": type(entry).__name__},
                    timestamp=utc_now_iso(),
                )
            )
            continue
        code = entry.get("code")
        message = entry.get("message")
        if not isinstance(code, str) or not code.strip() or not isinstance(message, str) or not message.strip():
            errors.append(
                ErrorRecord(
                    code="OSF_INDEX_ERROR_ENTRY_INVALID",
                    message="OpenSSF index error entry requires non-empty string code and message",
                    context={**loc, "actual_code_type": type(code).__name__, "actual_message_type": type(message).__name__},
                    timestamp=utc_now_iso(),
                )
            )
            continue
        if "context" in entry and not isinstance(entry["context"], dict):
            errors.append(ErrorRecord(code="OSF_INDEX_ERROR_ENTRY_INVALID", message="OpenSSF index error context must be an object", context=loc, timestamp=utc_now_iso()))
        if "retryable" in entry and not isinstance(entry["retryable"], bool):
            errors.append(ErrorRecord(code="OSF_INDEX_ERROR_ENTRY_INVALID", message="OpenSSF index error retryable must be boolean", context=loc, timestamp=utc_now_iso()))
        if "http_status" in entry and entry["http_status"] is not None and not _non_negative_int(entry["http_status"]):
            errors.append(ErrorRecord(code="OSF_INDEX_ERROR_ENTRY_INVALID", message="OpenSSF index error http_status must be a non-negative integer or null", context=loc, timestamp=utc_now_iso()))
        if "source_url" in entry and entry["source_url"] is not None and not isinstance(entry["source_url"], str):
            errors.append(ErrorRecord(code="OSF_INDEX_ERROR_ENTRY_INVALID", message="OpenSSF index error source_url must be a string or null", context=loc, timestamp=utc_now_iso()))
        if "timestamp" in entry and entry["timestamp"] is not None and not isinstance(entry["timestamp"], str):
            errors.append(ErrorRecord(code="OSF_INDEX_ERROR_ENTRY_INVALID", message="OpenSSF index error timestamp must be a string or null", context=loc, timestamp=utc_now_iso()))
    return errors


def _validate_npm_record_count_indexed(index: dict[str, Any], *, default: int, path: Path, snapshot_id: str | None = None) -> int:
    source_location = str(path)
    for err in _index_count_type_errors(index, source_location=source_location, snapshot_id=snapshot_id) + _index_count_consistency_errors(index, source_location=source_location, snapshot_id=snapshot_id):
        raise OpenSSFClientError(err)
    if "npm_record_count_indexed" in index:
        return int(index["npm_record_count_indexed"])
    snapshot = index.get("snapshot")
    if isinstance(snapshot, dict) and _non_negative_int(snapshot.get("npm_record_count")):
        return int(snapshot["npm_record_count"])
    if isinstance(index.get("packages"), dict):
        return _actual_indexed_npm_record_count(index)
    return default


def validate_index_schema(index: Any, *, source_location: str | None = None, snapshot_id: str | None = None) -> list[ErrorRecord]:
    base_context = {"source_location": source_location, "snapshot_id": snapshot_id}
    errors: list[ErrorRecord] = []

    def add(code: str, message: str, context: dict[str, Any] | None = None) -> None:
        if len(errors) < MAX_INDEX_SCHEMA_ERRORS:
            errors.append(ErrorRecord(code=code, message=message, context={**base_context, **(context or {})}))

    if not isinstance(index, dict):
        add("OSF_INDEX_SCHEMA_INVALID", "OpenSSF index root must be object", context={"actual_type": type(index).__name__})
        return errors
    version = index.get("index_schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version not in SUPPORTED_INDEX_SCHEMA_VERSIONS:
        add(
            "OSF_INDEX_SCHEMA_VERSION_UNSUPPORTED",
            "OpenSSF index has missing or unsupported index_schema_version",
            context={"actual_version": version, "supported_versions": sorted(SUPPORTED_INDEX_SCHEMA_VERSIONS)},
        )
        return errors
    for err in _index_count_type_errors(index, source_location=source_location, snapshot_id=snapshot_id) + _index_errors_field_errors(index, source_location=source_location, snapshot_id=snapshot_id):
        add(err.code, err.message, err.context)
    if "packages" not in index:
        add("OSF_INDEX_PACKAGES_MISSING", "OpenSSF index is missing required 'packages' field")
        return errors
    packages = index.get("packages")
    if not isinstance(packages, dict):
        add("OSF_INDEX_PACKAGES_INVALID", "OpenSSF index 'packages' must be an object mapping package names to record lists", context={"actual_type": type(packages).__name__})
        return errors
    for pkg, records in packages.items():
        if not isinstance(pkg, str) or not pkg.strip():
            add("OSF_INDEX_PACKAGE_KEY_INVALID", "OpenSSF index contains an invalid package key", context={"package_key": repr(pkg)})
            continue
        if not isinstance(records, list):
            add("OSF_INDEX_RECORDS_INVALID", "OpenSSF index package records must be a list", context={"package_name": pkg, "actual_type": type(records).__name__})
            continue
        for idx, rec in enumerate(records):
            loc = {"package_name": pkg, "record_index": idx}
            if not isinstance(rec, dict):
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record must be an object", context={**loc, "actual_type": type(rec).__name__})
                continue
            rid = rec.get("record_id")
            eco = rec.get("ecosystem")
            pname = rec.get("package_name")
            versions = rec.get("affected_versions")
            has_ranges = rec.get("has_ranges")
            source_path = rec.get("source_path")
            if not isinstance(rid, str) or not rid.strip():
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record missing record_id", context=loc)
            if not isinstance(eco, str) or not eco.strip():
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record missing ecosystem", context=loc)
            if not isinstance(pname, str) or not pname.strip():
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record missing package_name", context=loc)
            elif pname != pkg:
                add("OSF_INDEX_PACKAGE_NAME_MISMATCH", "OpenSSF index record package_name does not match its package key", context={**loc, "package_key": pkg, "record_package_name": pname})
            if not isinstance(versions, list) or any(not isinstance(v, str) for v in versions):
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record affected_versions must be a list of strings", context=loc)
            if not isinstance(has_ranges, bool):
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record has_ranges must be boolean", context=loc)
            if not isinstance(source_path, str) or not source_path.strip():
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record missing source_path", context=loc)
            if "withdrawn_path" in rec and not isinstance(rec["withdrawn_path"], bool):
                add("OSF_INDEX_RECORD_INVALID", "OpenSSF index record withdrawn_path must be boolean", context=loc)
            if rec.get("_invalid_record") is True:
                reason = rec.get("_invalid_reason")
                if not isinstance(reason, str) or not reason.strip():
                    add("OSF_INDEX_RECORD_INVALID", "OpenSSF index invalid record missing _invalid_reason", context=loc)
    if not errors:
        for err in _index_count_consistency_errors(index, source_location=source_location, snapshot_id=snapshot_id):
            add(err.code, err.message, err.context)
    return errors


def validate_snapshot_metadata(
    metadata: Any,
    *,
    computed_index_sha: str | None = None,
    strict_index_sha: bool = False,
    source_location: str | None = None,
) -> list[ErrorRecord]:
    base_context = {"source_location": source_location}
    errors: list[ErrorRecord] = []

    def add(code: str, message: str, context: dict[str, Any] | None = None) -> None:
        errors.append(ErrorRecord(code=code, message=message, context={**base_context, **(context or {})}, timestamp=utc_now_iso()))

    if not isinstance(metadata, dict):
        add("OSF_METADATA_INVALID", "OpenSSF snapshot metadata must be an object", context={"actual_type": type(metadata).__name__})
        return errors

    for field in _METADATA_STR_FIELDS:
        value = metadata.get(field)
        if not isinstance(value, str) or not value.strip():
            add("OSF_METADATA_MISSING_FIELD", "OpenSSF snapshot metadata is missing a required string field", context={"field": field})
    source_repo = metadata.get("source_repo")
    if isinstance(source_repo, str) and source_repo.strip() and source_repo != OFFICIAL_REPO:
        add("OSF_METADATA_INVALID_SOURCE_REPO", "OpenSSF snapshot metadata source_repo does not match official repository", context={"field": "source_repo", "expected": OFFICIAL_REPO, "actual": source_repo})
    source_kind = metadata.get("source_kind")
    if isinstance(source_kind, str) and source_kind.strip() and source_kind not in VALID_SOURCE_KINDS:
        add("OSF_METADATA_INVALID_SOURCE_KIND", "OpenSSF snapshot metadata has unsupported source_kind", context={"source_kind": source_kind, "supported_kinds": sorted(VALID_SOURCE_KINDS)})
    for field in _METADATA_OPTIONAL_STR_FIELDS:
        value = metadata.get(field)
        if value is not None and not isinstance(value, str):
            add("OSF_METADATA_INVALID_FIELD", "OpenSSF snapshot metadata field has invalid type", context={"field": field, "actual_type": type(value).__name__})
    for field in ("snapshot_ref_requested", "resolved_commit_sha"):
        value = metadata.get(field)
        if isinstance(value, str) and not _COMMIT_SHA_RE.fullmatch(value):
            add("OSF_METADATA_INVALID_COMMIT_SHA", "OpenSSF snapshot metadata commit SHA is invalid", context={"field": field})
    if metadata.get("resolved_commit_sha") is None and isinstance(metadata.get("snapshot_ref_requested"), str):
        provenance = metadata.get("commit_sha_provenance")
        if not isinstance(provenance, str) or not provenance.strip():
            add("OSF_METADATA_MISSING_FIELD", "OpenSSF snapshot metadata missing commit_sha_provenance for pinned SHA", context={"field": "commit_sha_provenance"})
    count = metadata.get("npm_record_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        add("OSF_METADATA_INVALID_FIELD", "OpenSSF snapshot metadata npm_record_count must be a non-negative integer", context={"field": "npm_record_count", "actual_type": type(count).__name__})
    retained = metadata.get("archive_retained")
    if not isinstance(retained, bool):
        add("OSF_METADATA_INVALID_FIELD", "OpenSSF snapshot metadata archive_retained must be boolean", context={"field": "archive_retained", "actual_type": type(retained).__name__})
    index_sha = metadata.get("index_sha256")
    if not isinstance(index_sha, str) or not _SHA256_REF_RE.fullmatch(index_sha):
        add("OSF_METADATA_MISSING_INTEGRITY", "OpenSSF snapshot metadata is missing a valid index_sha256", context={"field": "index_sha256"})
    elif strict_index_sha and computed_index_sha is not None and index_sha != computed_index_sha:
        add("OSF_METADATA_INDEX_SHA_MISMATCH", "OpenSSF snapshot metadata index_sha256 does not match index content", context={"expected": computed_index_sha, "actual": index_sha})
    archive_sha = metadata.get("archive_sha256")
    if archive_sha is not None and (not isinstance(archive_sha, str) or not _SHA256_REF_RE.fullmatch(archive_sha)):
        add("OSF_METADATA_MISSING_INTEGRITY", "OpenSSF snapshot metadata has invalid archive_sha256", context={"field": "archive_sha256"})
    elif retained is True and archive_sha is None:
        add("OSF_METADATA_MISSING_INTEGRITY", "OpenSSF snapshot metadata claims archive_retained but archive_sha256 is missing", context={"field": "archive_sha256"})
    return errors


@dataclass
class SnapshotMetadata:
    source_repo: str
    snapshot_ref_requested: str | None
    resolved_commit_sha: str | None
    commit_sha_provenance: str | None
    snapshot_id: str
    retrieved_at: str | None
    source_kind: str
    source_location: str | None
    archive_sha256: str | None
    index_sha256: str | None
    npm_record_count: int
    license: str = "Apache-2.0"
    archive_retained: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_repo": self.source_repo,
            "snapshot_ref_requested": self.snapshot_ref_requested,
            "resolved_commit_sha": self.resolved_commit_sha,
            "commit_sha_provenance": self.commit_sha_provenance,
            "snapshot_id": self.snapshot_id,
            "retrieved_at": self.retrieved_at,
            "source_kind": self.source_kind,
            "source_location": self.source_location,
            "archive_sha256": self.archive_sha256,
            "index_sha256": self.index_sha256,
            "npm_record_count": self.npm_record_count,
            "license": self.license,
            "archive_retained": self.archive_retained,
        }


@dataclass
class MaliciousRecord:
    record_id: str
    ecosystem: str
    package_name: str
    source_path: str
    record_sha256: str
    modified: str | None = None
    published: str | None = None
    withdrawn: str | None = None
    aliases: list[str] = field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    affected_versions: list[str] = field(default_factory=list)
    has_ranges: bool = False
    affected_entries: list[dict[str, Any]] = field(default_factory=list)
    withdrawn_path: bool = False
    origins: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "ecosystem": self.ecosystem,
            "package_name": self.package_name,
            "source_path": self.source_path,
            "record_sha256": self.record_sha256,
            "modified": self.modified,
            "published": self.published,
            "withdrawn": self.withdrawn,
            "aliases": list(self.aliases),
            "summary": self.summary,
            "details": self.details,
            "affected_versions": list(self.affected_versions),
            "has_ranges": self.has_ranges,
            "affected_entries": _jsonable(self.affected_entries),
            "withdrawn_path": self.withdrawn_path,
            "origins": _jsonable(self.origins),
            "references": _jsonable(self.references),
        }


class OpenSSFClient:
    def __init__(
        self,
        *,
        cache_dir: str | Path | None = DEFAULT_CACHE_DIR,
        cache_mode: str = "read_write",
        offline: bool = False,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        backoff_seconds: float = 1.0,
        retain_raw_snapshot: bool = True,
        user_agent: str = "dep-risk-s4/0.1 (+research; stdlib)",
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_archive_uncompressed_bytes: int = DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
        max_member_count: int = DEFAULT_MAX_MEMBER_COUNT,
        max_archive_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
        max_index_bytes: int = DEFAULT_MAX_INDEX_BYTES,
        max_local_directories: int = DEFAULT_MAX_LOCAL_DIRECTORIES,
        max_local_depth: int = DEFAULT_MAX_LOCAL_DEPTH,
    ) -> None:
        if cache_dir is not None and not isinstance(cache_dir, (str, Path)):
            raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_CACHE_DIR", "cache_dir must be a path string, Path, or None")
        validate_client_config(
            cache_mode=cache_mode,
            offline=offline,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            retain_raw_snapshot=retain_raw_snapshot,
            user_agent=user_agent,
            max_download_bytes=max_download_bytes,
            max_archive_uncompressed_bytes=max_archive_uncompressed_bytes,
            max_member_bytes=max_member_bytes,
            max_member_count=max_member_count,
            max_archive_entries=max_archive_entries,
            max_index_bytes=max_index_bytes,
            max_local_directories=max_local_directories,
            max_local_depth=max_local_depth,
        )
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.cache_mode = cache_mode
        self.offline = offline
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.retain_raw_snapshot = retain_raw_snapshot
        self.user_agent = user_agent
        self.max_download_bytes = max_download_bytes
        self.max_archive_uncompressed_bytes = max_archive_uncompressed_bytes
        self.max_member_bytes = max_member_bytes
        self.max_member_count = max_member_count
        self.max_archive_entries = max_archive_entries
        self.max_index_bytes = max_index_bytes
        self.max_local_directories = max_local_directories
        self.max_local_depth = max_local_depth

    def _now(self) -> str:
        return utc_now_iso()

    def _err(self, code: str, message: str, *, context: dict[str, Any] | None = None, retryable: bool = False, http_status: int | None = None, source_url: str | None = None) -> ErrorRecord:
        return ErrorRecord(code=code, message=message, context=context or {}, retryable=retryable, http_status=http_status, source_url=source_url, timestamp=self._now())

    def _cache_write_enabled(self) -> bool:
        return self.cache_mode == "read_write" and self.cache_dir is not None

    def _cache_enabled(self) -> bool:
        return self.cache_mode in {"read_write", "read_only"} and self.cache_dir is not None

    def _local_file_size_limit(self, rel: str) -> int:
        if rel == "index.json" or rel == "manifest.json":
            return self.max_index_bytes
        if rel == "archive.tar.gz":
            return self.max_download_bytes
        return self.max_member_bytes

    def _validate_open_fd(self, fd: int, *, path: Path, rel: str | None, want_dir: bool, expected: tuple[int, int] | None = None, max_bytes: int | None = None, expected_size: int | None = None) -> tuple[int, int]:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise OpenSSFClientError(self._err("OSF_READ_ERROR", "Failed to stat local snapshot entry", context={"path": str(path), "rel": rel, "error": str(exc)})) from exc
        return _validate_stat_identity(st, path=path, rel=rel, want_dir=want_dir, expected=expected, max_bytes=max_bytes, expected_size=expected_size)

    def _open_validated_local_dir_ref(self, snapshot_path: Path) -> _LocalDirRef:
        fd = _open_no_follow_fd(snapshot_path, want_dir=True, rel=None)
        try:
            dev, ino = self._validate_open_fd(fd, path=snapshot_path, rel=None, want_dir=True)
        finally:
            os.close(fd)
        return _LocalDirRef("", dev, ino)

    def _open_validated_local_file_fd(self, ref: _LocalFileRef) -> int:
        if os.name == "nt":
            current_path = ref.root
            for idx, dir_ref in enumerate(ref.dirs):
                if idx > 0:
                    current_path = current_path / dir_ref.name
                dir_fd = _open_no_follow_fd(current_path, want_dir=True, rel=None)
                try:
                    self._validate_open_fd(dir_fd, path=current_path, rel=None, want_dir=True, expected=(dir_ref.dev, dir_ref.ino))
                finally:
                    os.close(dir_fd)
            fd = _open_no_follow_fd(ref.path, want_dir=False, rel=ref.rel)
            try:
                self._validate_open_fd(fd, path=ref.path, rel=ref.rel, want_dir=False, expected=(ref.dev, ref.ino), max_bytes=ref.limit, expected_size=ref.size)
            except Exception:
                os.close(fd)
                raise
            return fd

        if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
            raise OpenSSFClientError(self._err("OSF_UNSAFE_LOCAL_PATH", "Safe directory-relative local file open is unsupported on this platform", context={"path": str(ref.path), "rel": ref.rel}))
        dir_fd = _open_no_follow_fd(ref.root, want_dir=True, rel=None)
        current_path = ref.root
        try:
            self._validate_open_fd(dir_fd, path=current_path, rel=None, want_dir=True, expected=(ref.dirs[0].dev, ref.dirs[0].ino))
            for dir_ref in ref.dirs[1:]:
                next_fd = _open_posix_relative_fd(dir_ref.name, dir_fd, want_dir=True, path=current_path / dir_ref.name, rel=None)
                os.close(dir_fd)
                dir_fd = next_fd
                current_path = current_path / dir_ref.name
                self._validate_open_fd(dir_fd, path=current_path, rel=None, want_dir=True, expected=(dir_ref.dev, dir_ref.ino))
            fd = _open_posix_relative_fd(ref.name, dir_fd, want_dir=False, path=ref.path, rel=ref.rel)
        finally:
            os.close(dir_fd)
        try:
            self._validate_open_fd(fd, path=ref.path, rel=ref.rel, want_dir=False, expected=(ref.dev, ref.ino), max_bytes=ref.limit, expected_size=ref.size)
        except Exception:
            os.close(fd)
            raise
        return fd

    def _iter_local_tree_files(self, snapshot_path: Path) -> Iterator[_LocalFileRef]:
        if snapshot_path.is_symlink():
            raise OpenSSFClientError(self._err("OSF_UNSAFE_LOCAL_PATH", "Local snapshot root must not be a symlink", context={"path": str(snapshot_path), "source_location": str(snapshot_path)}))
        if not snapshot_path.is_dir():
            raise OpenSSFClientError(self._err("OSF_READ_ERROR", "Local snapshot directory does not exist", context={"path": str(snapshot_path), "source_location": str(snapshot_path)}))
        root_ref = self._open_validated_local_dir_ref(snapshot_path)
        stack: list[tuple[Path, str, int, tuple[_LocalDirRef, ...]]] = [(snapshot_path, "", 0, (root_ref,))]
        directories = 1
        member_count = 0
        total_bytes = 0
        while stack:
            current, prefix, depth, dir_chain = stack.pop()
            try:
                entries_iter = os.scandir(current)
            except OSError as exc:
                raise OpenSSFClientError(self._err("OSF_READ_ERROR", "Failed to scan local snapshot directory", context={"path": str(current), "error": str(exc)})) from exc
            with entries_iter as entries:
                for entry in entries:
                    rel = f"{prefix}/{entry.name}" if prefix else entry.name
                    p = Path(entry.path)
                    try:
                        if entry.is_symlink():
                            raise OpenSSFClientError(self._err("OSF_UNSAFE_LOCAL_PATH", "Local snapshot contains a symlink", context={"path": str(p), "source_location": str(snapshot_path)}))
                        if entry.is_dir(follow_symlinks=False):
                            entry_st = os.stat(entry.path, follow_symlinks=False)
                            _validate_stat_identity(entry_st, path=p, rel=rel, want_dir=True)
                            dev, ino = _identity_from_stat(entry_st, path=p, rel=rel)
                            directories += 1
                            if directories > self.max_local_directories:
                                raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Local snapshot directory has too many directories", context={"limit": self.max_local_directories, "directory_count": directories, "source_location": str(snapshot_path)}))
                            if depth + 1 > self.max_local_depth:
                                raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Local snapshot directory exceeds depth limit", context={"limit": self.max_local_depth, "depth": depth + 1, "source_location": str(snapshot_path)}))
                            stack.append((p, rel, depth + 1, dir_chain + (_LocalDirRef(entry.name, dev, ino),)))
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        entry_st = os.stat(entry.path, follow_symlinks=False)
                        _validate_stat_identity(entry_st, path=p, rel=rel, want_dir=False)
                        dev, ino = _identity_from_stat(entry_st, path=p, rel=rel)
                        size = entry_st.st_size
                    except OpenSSFClientError:
                        raise
                    except OSError as exc:
                        raise OpenSSFClientError(self._err("OSF_READ_ERROR", "Failed to stat local snapshot entry", context={"path": str(p), "error": str(exc)})) from exc
                    member_count += 1
                    if member_count > self.max_member_count:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Local snapshot directory has too many files", context={"limit": self.max_member_count, "member_count": member_count, "source_location": str(snapshot_path)}))
                    limit = self._local_file_size_limit(rel)
                    if size > limit:
                        code = "OSF_INDEX_TOO_LARGE" if rel in {"index.json", "manifest.json"} else "OSF_ARCHIVE_TOO_LARGE"
                        raise OpenSSFClientError(self._err(code, "Local snapshot file exceeds size limit", context={"path": str(p), "size": size, "limit_bytes": limit, "source_location": str(snapshot_path)}))
                    total_bytes += size
                    if total_bytes > self.max_archive_uncompressed_bytes:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Local snapshot directory exceeds total size limit", context={"limit_bytes": self.max_archive_uncompressed_bytes, "total_bytes": total_bytes, "source_location": str(snapshot_path)}))
                    yield _LocalFileRef(path=p, root=snapshot_path, rel=rel, name=entry.name, size=size, limit=limit, dev=dev, ino=ino, dirs=dir_chain)

    def _snapshot_id_from_entries(self, entries: list[tuple[str, int, str]]) -> str:
        h = hashlib.sha256()
        for rel, actual_size, digest in sorted(entries, key=lambda item: item[0]):
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(str(actual_size).encode("ascii"))
            h.update(b"\0")
            h.update(digest.encode("ascii"))
            h.update(b"\n")
        return f"local-tree-{h.hexdigest()[:16]}"

    def _snapshot_dir(self, snapshot_id: str) -> Path:
        assert self.cache_dir is not None
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in snapshot_id)
        return self.cache_dir / "snapshots" / safe

    def _manifest_path(self, snapshot_id: str) -> Path:
        return self._snapshot_dir(snapshot_id) / "manifest.json"

    def _index_path(self, snapshot_id: str) -> Path:
        return self._snapshot_dir(snapshot_id) / "index.json"

    def _archive_path(self, snapshot_id: str) -> Path:
        return self._snapshot_dir(snapshot_id) / "archive.tar.gz"

    def _write_json(self, path: Path, data: dict[str, Any], max_bytes: int | None = None) -> None:
        text = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        encoded = text.encode("utf-8")
        if max_bytes is not None and len(encoded) > max_bytes:
            raise OpenSSFClientError(self._err("OSF_INDEX_TOO_LARGE", "OpenSSF index or manifest exceeds size limit", context={"path": str(path), "size": len(encoded), "limit_bytes": max_bytes}))
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(encoded)
        tmp.replace(path)

    def _read_json(self, path: Path, max_bytes: int | None = None) -> dict[str, Any]:
        try:
            data = _read_bounded_bytes(path, max_bytes) if max_bytes is not None else path.read_bytes()
            return _parse_json_dict(data, path)
        except OpenSSFClientError as exc:
            if exc.error_record.code == "OSF_ARCHIVE_TOO_LARGE" and max_bytes is not None:
                raise OpenSSFClientError(self._err("OSF_INDEX_TOO_LARGE", "OpenSSF index or manifest exceeds size limit", context={"path": str(path), "limit_bytes": max_bytes, "size": exc.error_record.context.get("size")})) from exc
            raise

    def _read_json_from_validated_file(self, ref: _LocalFileRef) -> dict[str, Any]:
        return _parse_json_dict(self._read_validated_local_bytes(ref), ref.path, rel=ref.rel)

    def _read_validated_local_bytes(self, ref: _LocalFileRef) -> bytes:
        fd = self._open_validated_local_file_fd(ref)
        with os.fdopen(fd, "rb") as f:
            data = b"".join(_iter_bounded_file_chunks_from_file(f, ref.limit, path=ref.path, rel=ref.rel))
        if len(data) != ref.size:
            raise OpenSSFClientError(self._err("OSF_FILE_CHANGED_DURING_SCAN", "Local snapshot file changed while being read", context={"path": str(ref.path), "rel": ref.rel, "size_before": ref.size, "bytes_read": len(data)}))
        return data

    def _sleep_backoff(self, attempt: int) -> None:
        exponent = min(max(attempt, 0), MAX_MAX_RETRIES - 1)
        time.sleep(min(self.backoff_seconds * (2 ** exponent), 30.0))

    def _download_archive(self, ref: str) -> bytes:
        commit_sha = validate_snapshot_ref(ref)
        url = f"{OFFICIAL_CODELOAD}/{commit_sha}"
        last: ErrorRecord | None = None
        for attempt in range(self.max_retries + 1):
            req = urlrequest.Request(url, headers={"User-Agent": self.user_agent, "Accept": "application/octet-stream"})
            try:
                with urlrequest.urlopen(req, timeout=self.timeout_seconds) as resp:
                    status = getattr(resp, "status", 200)
                    if status != 200:
                        raise OpenSSFClientError(self._err("OSF_HTTP_ERROR", f"Unexpected HTTP status {status}", http_status=status, source_url=url))
                    headers = getattr(resp, "headers", None) or {}
                    content_length = headers.get("Content-Length") if hasattr(headers, "get") else None
                    try:
                        if content_length is not None and int(content_length) > self.max_download_bytes:
                            raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive download exceeds size limit", context={"limit_bytes": self.max_download_bytes, "content_length": int(content_length)}, source_url=url))
                    except (TypeError, ValueError):
                        pass
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > self.max_download_bytes:
                            raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive download exceeds size limit", context={"limit_bytes": self.max_download_bytes}, source_url=url))
                        chunks.append(chunk)
                    return b"".join(chunks)
            except urlerror.HTTPError as exc:
                status = int(getattr(exc, "code", 0) or 0)
                body = b""
                try:
                    body = exc.read(_HTTP_ERROR_PREVIEW_BYTES) or b""
                except Exception:
                    body = b""
                retryable = status in {429, 500, 502, 503, 504}
                last = self._err("OSF_HTTP_ERROR", f"OpenSSF archive download failed with HTTP {status}", context={"status": status, "body_preview": body[:_HTTP_ERROR_PREVIEW_BYTES].decode("utf-8", errors="replace")}, retryable=retryable, http_status=status, source_url=url)
                if retryable and attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise OpenSSFClientError(last) from exc
            except (urlerror.URLError, TimeoutError, OSError) as exc:
                last = self._err("OSF_NETWORK_ERROR", f"OpenSSF archive download failed: {exc}", context={"error_type": type(exc).__name__}, retryable=True, source_url=url)
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise OpenSSFClientError(last) from exc
        assert last is not None
        raise OpenSSFClientError(last)

    def _safe_member_name(self, name: str) -> str | None:
        if not name or name.startswith("/") or name.startswith("\\"):
            return None
        parts = name.replace("\\", "/").split("/")
        if any(p in {"", ".", ".."} for p in parts):
            return None
        return "/".join(parts)

    def _iter_npm_json_members(self, tar_bytes: bytes) -> Iterator[tuple[str, bytes]]:
        if len(tar_bytes) > self.max_download_bytes:
            raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive exceeds size limit", context={"limit_bytes": self.max_download_bytes, "archive_bytes": len(tar_bytes)}))
        try:
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                entry_count = 0
                relevant_count = 0
                total_uncompressed = 0
                for member in tf:
                    entry_count += 1
                    if entry_count > self.max_archive_entries:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive has too many entries", context={"limit": self.max_archive_entries, "entry_count": entry_count}))
                    safe = self._safe_member_name(member.name.rstrip("/"))
                    if safe is None:
                        raise OpenSSFClientError(self._err("OSF_UNSAFE_ARCHIVE_PATH", "Archive contains unsafe member path", context={"member": member.name}))
                    if member.isdir():
                        continue
                    if not member.isfile():
                        raise OpenSSFClientError(self._err("OSF_UNSAFE_ARCHIVE_ENTRY", "Archive contains unsupported non-regular member (symlink, hardlink, device, or FIFO)", context={"member": member.name, "type": repr(member.type)}))
                    if member.size > self.max_member_bytes:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Archive member exceeds size limit", context={"member": member.name, "size": member.size, "limit_bytes": self.max_member_bytes}))
                    total_uncompressed += member.size
                    if total_uncompressed > self.max_archive_uncompressed_bytes:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive exceeds uncompressed size limit", context={"limit_bytes": self.max_archive_uncompressed_bytes}))
                    parts = safe.split("/")
                    if len(parts) < 5 or not parts[-1].endswith(".json"):
                        continue
                    try:
                        idx = parts.index("osv")
                    except ValueError:
                        continue
                    if tuple(parts[idx:idx + 3]) not in {("osv", "malicious", "npm"), ("osv", "withdrawn", "npm")}:
                        continue
                    relevant_count += 1
                    if relevant_count > self.max_member_count:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "OpenSSF archive has too many members", context={"limit": self.max_member_count, "member_count": relevant_count}))
                    f = tf.extractfile(member)
                    if f is None:
                        continue
                    data = f.read(self.max_member_bytes + 1)
                    if len(data) > self.max_member_bytes:
                        raise OpenSSFClientError(self._err("OSF_ARCHIVE_TOO_LARGE", "Archive member exceeds size limit", context={"member": member.name, "limit_bytes": self.max_member_bytes}))
                    yield "/".join(parts[idx:]), data
        except OpenSSFClientError:
            raise
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise OpenSSFClientError(self._err("OSF_INVALID_ARCHIVE", f"Invalid OpenSSF archive: {exc}", context={"error": str(exc)})) from exc

    def _normalize_affected(self, affected: Any) -> tuple[list[str], bool, list[dict[str, Any]], list[str]]:
        versions: list[str] = []
        has_ranges = False
        normalized: list[dict[str, Any]] = []
        errors: list[str] = []
        if affected is None:
            return versions, has_ranges, normalized, errors
        if not isinstance(affected, list):
            return versions, has_ranges, normalized, ["affected_not_list"]
        for idx, entry in enumerate(affected):
            if not isinstance(entry, dict):
                errors.append(f"affected[{idx}]_not_object")
                continue
            pkg = entry.get("package") if isinstance(entry.get("package"), dict) else {}
            ent = {
                "ecosystem": pkg.get("ecosystem") if isinstance(pkg.get("ecosystem"), str) else None,
                "name": pkg.get("name") if isinstance(pkg.get("name"), str) else None,
                "versions": [],
                "ranges": [],
                "has_ranges": False,
            }
            vers = entry.get("versions")
            if isinstance(vers, list):
                for v in vers:
                    if isinstance(v, str) and v.strip():
                        vv = v.strip()
                        ent["versions"].append(vv)
                        versions.append(vv)
                    else:
                        errors.append(f"affected[{idx}]_invalid_version")
            elif vers is not None:
                errors.append(f"affected[{idx}]_versions_not_list")
            ranges = entry.get("ranges")
            if isinstance(ranges, list):
                if ranges:
                    has_ranges = True
                    ent["has_ranges"] = True
                for r in ranges:
                    if isinstance(r, dict):
                        ent["ranges"].append(_jsonable(r))
                    else:
                        errors.append(f"affected[{idx}]_invalid_range")
            elif ranges is not None:
                errors.append(f"affected[{idx}]_ranges_not_list")
            normalized.append(ent)
        seen: set[str] = set()
        out: list[str] = []
        for v in versions:
            if v not in seen:
                seen.add(v)
                out.append(v)
        return out, has_ranges, normalized, errors

    def _infer_package_from_path(self, source_path: str) -> str | None:
        parts = source_path.replace("\\", "/").split("/")
        if len(parts) < 5 or tuple(parts[0:3]) not in {("osv", "malicious", "npm"), ("osv", "withdrawn", "npm")}:
            return None
        rest = parts[3:-1]
        if len(rest) == 1 and rest[0] and not rest[0].startswith("@"):
            return rest[0]
        if len(rest) == 2 and rest[0].startswith("@") and rest[1]:
            return f"{rest[0]}/{rest[1]}"
        return None

    def _parse_mal_record(self, source_path: str, data: bytes) -> tuple[MaliciousRecord | None, list[ErrorRecord]]:
        errs: list[ErrorRecord] = []
        try:
            obj = json.loads(data.decode("utf-8"))
        except Exception as exc:
            return None, [self._err("OSF_INVALID_JSON", "Malformed malicious record JSON", context={"source_path": source_path, "error": str(exc)})]
        if not isinstance(obj, dict):
            return None, [self._err("OSF_INVALID_RECORD", "Malicious record root must be object", context={"source_path": source_path})]
        record_id = obj.get("id")
        if not isinstance(record_id, str) or not record_id.strip():
            return None, [self._err("OSF_INVALID_RECORD", "Malicious record missing id", context={"source_path": source_path})]
        record_id = record_id.strip()
        versions_all, has_ranges_all, normalized_entries, shape_errors = self._normalize_affected(obj.get("affected"))
        for issue in shape_errors:
            errs.append(self._err("OSF_INVALID_FIELD", "Invalid affected/version/range shape", context={"source_path": source_path, "record_id": record_id, "issue": issue}))
        npm_entries = [e for e in normalized_entries if e.get("ecosystem") == "npm" and isinstance(e.get("name"), str) and e.get("name")]
        npm_names = [e["name"] for e in npm_entries]
        unique_names = list(dict.fromkeys(npm_names))
        if len(unique_names) == 1:
            package_name = unique_names[0]
        elif len(unique_names) > 1:
            errs.append(self._err("OSF_AMBIGUOUS_RECORD", "Record contains multiple npm package names", context={"source_path": source_path, "record_id": record_id, "package_names": unique_names}))
            return None, errs
        else:
            package_name = self._infer_package_from_path(source_path)
            if not package_name:
                errs.append(self._err("OSF_NO_NPM_AFFECTED", "Record has no usable npm affected package", context={"source_path": source_path, "record_id": record_id}))
                return None, errs
            # Path suggests npm package, but affected entries do not contain a matching npm ecosystem entry.
            errs.append(self._err("OSF_ECOSYSTEM_MISMATCH", "Record under npm path lacks npm affected package evidence", context={"source_path": source_path, "record_id": record_id, "package_name": package_name}))
            return None, errs

        # Use only npm affected entries for version evidence.
        versions: list[str] = []
        has_ranges = False
        for e in npm_entries:
            if e.get("name") != package_name:
                continue
            for v in e.get("versions", []):
                if isinstance(v, str) and v not in versions:
                    versions.append(v)
            if e.get("has_ranges") is True:
                has_ranges = True

        aliases = [a for a in obj.get("aliases", []) if isinstance(a, str)] if isinstance(obj.get("aliases"), list) else []
        refs = [r for r in obj.get("references", []) if isinstance(r, dict)] if isinstance(obj.get("references"), list) else []
        origins: list[dict[str, Any]] = []
        dbs = obj.get("database_specific")
        if isinstance(dbs, dict) and isinstance(dbs.get("malicious-packages-origins"), list):
            origins = [o for o in dbs["malicious-packages-origins"] if isinstance(o, dict)]
        rec = MaliciousRecord(
            record_id=record_id,
            ecosystem="npm",
            package_name=package_name,
            source_path=source_path,
            record_sha256=sha256_bytes(data),
            modified=obj.get("modified") if isinstance(obj.get("modified"), str) else None,
            published=obj.get("published") if isinstance(obj.get("published"), str) else None,
            withdrawn=obj.get("withdrawn") if isinstance(obj.get("withdrawn"), str) else None,
            aliases=aliases,
            summary=obj.get("summary") if isinstance(obj.get("summary"), str) else None,
            details=obj.get("details") if isinstance(obj.get("details"), str) else None,
            affected_versions=versions,
            has_ranges=has_ranges,
            affected_entries=normalized_entries,
            withdrawn_path=_is_withdrawn_source_path(source_path),
            origins=origins,
            references=refs,
        )
        return rec, errs

    def build_index_from_archive_bytes(self, tar_bytes: bytes, *, snapshot_meta: dict[str, Any]) -> dict[str, Any]:
        records_by_package: dict[str, list[dict[str, Any]]] = {}
        errors: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        record_count = 0
        npm_record_count = 0
        for source_path, data in self._iter_npm_json_members(tar_bytes):
            record_count += 1
            rec, rec_errs = self._parse_mal_record(source_path, data)
            for e in rec_errs:
                (warnings if e.code in {"OSF_INVALID_FIELD"} else errors).append(e.to_dict())
            if rec is None:
                inferred = self._infer_package_from_path(source_path)
                if inferred:
                    invalid_reason = next((e.code for e in rec_errs if e.code != "OSF_INVALID_FIELD"), "OSF_INVALID_RECORD")
                    records_by_package.setdefault(inferred, []).append({
                        "record_id": "__INVALID__",
                        "ecosystem": "npm",
                        "package_name": inferred,
                        "source_path": source_path,
                        "record_sha256": sha256_bytes(data),
                        "modified": None,
                        "published": None,
                        "withdrawn": None,
                        "aliases": [],
                        "summary": None,
                        "details": None,
                        "affected_versions": [],
                        "has_ranges": False,
                        "affected_entries": [],
                        "withdrawn_path": _is_withdrawn_source_path(source_path),
                        "origins": [],
                        "references": [],
                        "_invalid_record": True,
                        "_invalid_reason": invalid_reason,
                    })
                continue
            npm_record_count += 1
            records_by_package.setdefault(rec.package_name, []).append(rec.to_dict())
            if rec.has_ranges and not rec.affected_versions:
                warnings.append(self._err("OSF_RANGE_ONLY_RECORD", "Record has ranges but no explicit affected versions; version confirmation may be inconclusive", context={"source_path": source_path, "record_id": rec.record_id, "package_name": rec.package_name}).to_dict())
            elif not rec.affected_versions and not rec.has_ranges:
                warnings.append(self._err("OSF_NO_VERSION_EVIDENCE", "Record has no explicit affected versions/ranges; version cannot be conclusively matched", context={"source_path": source_path, "record_id": rec.record_id, "package_name": rec.package_name}).to_dict())
        for pkg in list(records_by_package.keys()):
            records_by_package[pkg].sort(key=lambda r: (r.get("record_id") or "", r.get("source_path") or "", r.get("modified") or ""))
        index = {
            "index_schema_version": INDEX_SCHEMA_VERSION,
            "snapshot": _jsonable(snapshot_meta),
            "generated_at": self._now(),
            "record_count_scanned": record_count,
            "npm_record_count_indexed": npm_record_count,
            "packages": {k: records_by_package[k] for k in sorted(records_by_package.keys())},
            "errors": errors,
            "warnings": warnings,
        }
        return index

    def _persist_snapshot(self, snapshot_id: str, *, manifest: dict[str, Any], index: dict[str, Any], tar_bytes: bytes | None) -> None:
        if not self._cache_write_enabled():
            return
        self._snapshot_dir(snapshot_id).mkdir(parents=True, exist_ok=True)
        if tar_bytes is not None and self.retain_raw_snapshot:
            self._archive_path(snapshot_id).write_bytes(tar_bytes)
        self._write_json(self._manifest_path(snapshot_id), manifest, self.max_index_bytes)
        self._write_json(self._index_path(snapshot_id), index, self.max_index_bytes)

    def _ensure_valid_index_schema(self, index: Any, *, source_location: str | None = None, snapshot_id: str | None = None) -> None:
        schema_errors = validate_index_schema(index, source_location=source_location, snapshot_id=snapshot_id)
        if not schema_errors:
            return
        primary = schema_errors[0]
        context = dict(primary.context)
        context.update({
            "schema_error_count": len(schema_errors),
            "schema_error_codes": sorted({e.code for e in schema_errors}),
            "schema_errors": [e.to_dict() for e in schema_errors],
        })
        raise OpenSSFClientError(ErrorRecord(code=primary.code, message=primary.message, context=context, timestamp=primary.timestamp))

    def _ensure_valid_snapshot_metadata(self, metadata: Any, *, computed_index_sha: str | None = None, strict_index_sha: bool = False, label: str = "snapshot") -> None:
        errors = validate_snapshot_metadata(
            metadata,
            computed_index_sha=computed_index_sha,
            strict_index_sha=strict_index_sha,
            source_location=str(self.cache_dir) if self.cache_dir is not None else None,
        )
        if not errors:
            return
        primary = errors[0]
        context = dict(primary.context)
        context.update({"label": label, "metadata_error_count": len(errors), "metadata_error_codes": sorted({e.code for e in errors}), "metadata_errors": [e.to_dict() for e in errors]})
        raise OpenSSFClientError(ErrorRecord(code=primary.code, message=primary.message, context=context, timestamp=primary.timestamp))

    def _ensure_manifest_index_metadata_match(self, manifest: Any, index_snapshot: Any, *, snapshot_id: str) -> None:
        if not isinstance(manifest, dict) or not isinstance(index_snapshot, dict):
            raise OpenSSFClientError(self._err("OSF_METADATA_MISMATCH", "Cached manifest and index snapshot metadata must both be objects", context={"snapshot_id": snapshot_id}))
        mismatches = {field: {"manifest": manifest.get(field), "index_snapshot": index_snapshot.get(field)} for field in _METADATA_COMPARE_FIELDS if manifest.get(field) != index_snapshot.get(field)}
        if mismatches:
            raise OpenSSFClientError(self._err("OSF_METADATA_MISMATCH", "Cached manifest and index snapshot metadata are inconsistent", context={"snapshot_id": snapshot_id, "mismatch_fields": sorted(mismatches), "mismatches": mismatches}))

    def _verify_archive_sha(self, snapshot_id: str, archive_path: Path, expected_archive_sha: Any, *, archive_retained: bool = True, source_location: str | None = None) -> list[ErrorRecord]:
        if not expected_archive_sha:
            return []
        if not archive_path.exists():
            if archive_retained:
                raise OpenSSFClientError(self._err("OSF_CACHE_INTEGRITY_ERROR", "Cached manifest claims archive is retained but archive file is missing", context={"snapshot_id": snapshot_id, "archive_path": str(archive_path), "expected": expected_archive_sha, "archive_retained": archive_retained, "source_location": source_location}))
            return [self._err("OSF_RAW_ARCHIVE_NOT_RETAINED", "Raw OpenSSF archive was not retained; verified index remains usable", context={"snapshot_id": snapshot_id, "archive_path": str(archive_path), "expected": expected_archive_sha, "archive_retained": False, "source_location": source_location})]
        actual_archive_sha = f"sha256:{sha256_file(archive_path, max_bytes=self.max_download_bytes)}"
        if actual_archive_sha != expected_archive_sha:
            raise OpenSSFClientError(self._err("OSF_HASH_MISMATCH", "Cached archive SHA-256 mismatch", context={"snapshot_id": snapshot_id, "expected": expected_archive_sha, "actual": actual_archive_sha, "archive_retained": archive_retained, "source_location": source_location}))
        return []

    def _verify_validated_archive_sha(
        self,
        snapshot_id: str,
        archive_ref: _LocalFileRef | None,
        archive_path: Path,
        expected_archive_sha: Any,
        *,
        archive_retained: bool,
        source_location: str | None = None,
    ) -> list[ErrorRecord]:
        if not expected_archive_sha:
            return []
        if archive_ref is None:
            if archive_retained:
                raise OpenSSFClientError(self._err("OSF_CACHE_INTEGRITY_ERROR", "Cached manifest claims archive is retained but archive file is missing", context={"snapshot_id": snapshot_id, "archive_path": str(archive_path), "expected": expected_archive_sha, "archive_retained": archive_retained, "source_location": source_location}))
            return [self._err("OSF_RAW_ARCHIVE_NOT_RETAINED", "Raw OpenSSF archive was not retained; verified index remains usable", context={"snapshot_id": snapshot_id, "archive_path": str(archive_path), "expected": expected_archive_sha, "archive_retained": False, "source_location": source_location})]
        actual_archive_sha = f"sha256:{sha256_bytes(self._read_validated_local_bytes(archive_ref))}"
        if actual_archive_sha != expected_archive_sha:
            raise OpenSSFClientError(self._err("OSF_HASH_MISMATCH", "Cached archive SHA-256 mismatch", context={"snapshot_id": snapshot_id, "expected": expected_archive_sha, "actual": actual_archive_sha, "archive_retained": archive_retained, "source_location": source_location}))
        return []

    def _load_cached_snapshot(self, snapshot_id: str) -> tuple[dict[str, Any], SnapshotMetadata, list[ErrorRecord]]:
        warnings: list[ErrorRecord] = []
        manifest_path = self._manifest_path(snapshot_id)
        if not manifest_path.exists():
            raise OpenSSFClientError(self._err("OSF_CACHE_MISS", "Cached snapshot manifest is missing", context={"snapshot_id": snapshot_id, "manifest_path": str(manifest_path)}))
        manifest = self._read_json(manifest_path, self.max_index_bytes)
        index_path = self._index_path(snapshot_id)
        if not index_path.exists():
            raise OpenSSFClientError(self._err("OSF_CACHE_MISS", "Cached snapshot index is missing", context={"snapshot_id": snapshot_id, "index_path": str(index_path)}))
        index = self._read_json(index_path, self.max_index_bytes)
        index_sha = compute_index_sha256(index)
        expected_index_sha = manifest.get("index_sha256")
        if not isinstance(expected_index_sha, str) or not expected_index_sha:
            raise OpenSSFClientError(self._err("OSF_HASH_MISMATCH", "Cached manifest is missing index_sha256; refusing unverified cached index", context={"snapshot_id": snapshot_id}))
        if expected_index_sha != index_sha:
            raise OpenSSFClientError(self._err("OSF_HASH_MISMATCH", "Cached index SHA-256 mismatch", context={"snapshot_id": snapshot_id, "expected": expected_index_sha, "actual": index_sha}))
        self._ensure_valid_snapshot_metadata(manifest, label="cached_manifest")
        index_snapshot = index.get("snapshot")
        self._ensure_valid_snapshot_metadata(index_snapshot, computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
        self._ensure_manifest_index_metadata_match(manifest, index_snapshot, snapshot_id=str(manifest.get("snapshot_id") or snapshot_id))
        source_location = str(manifest.get("source_location") or str(self._snapshot_dir(snapshot_id)))
        self._ensure_valid_index_schema(index, source_location=source_location, snapshot_id=str(manifest.get("snapshot_id") or snapshot_id))
        archive_retained = manifest["archive_retained"]
        warnings.extend(self._verify_archive_sha(snapshot_id, self._archive_path(snapshot_id), manifest.get("archive_sha256"), archive_retained=archive_retained, source_location=source_location))
        meta = SnapshotMetadata(
            source_repo=manifest["source_repo"],
            snapshot_ref_requested=manifest.get("snapshot_ref_requested"),
            resolved_commit_sha=manifest.get("resolved_commit_sha"),
            commit_sha_provenance=manifest.get("commit_sha_provenance"),
            snapshot_id=manifest["snapshot_id"],
            retrieved_at=manifest.get("retrieved_at"),
            source_kind=manifest["source_kind"],
            source_location=source_location,
            archive_sha256=manifest.get("archive_sha256"),
            index_sha256=index_sha,
            npm_record_count=_validate_npm_record_count_indexed(index, default=manifest["npm_record_count"], path=self._index_path(snapshot_id), snapshot_id=str(manifest.get("snapshot_id") or snapshot_id)),
            license=manifest["license"],
            archive_retained=archive_retained,
        )
        return index, meta, warnings

    def _load_snapshot_from_directory_tree(self, snapshot_path: Path) -> tuple[dict[str, Any], SnapshotMetadata, list[ErrorRecord]]:
        warnings: list[ErrorRecord] = []
        records_by_package: dict[str, list[dict[str, Any]]] = {}
        errors: list[dict[str, Any]] = []
        hash_entries: list[tuple[str, int, str]] = []
        record_count = 0
        npm_record_count = 0
        for ref in self._iter_local_tree_files(snapshot_path):
            p, rel, size = ref.path, ref.rel, ref.size
            data = self._read_validated_local_bytes(ref)
            actual_size = len(data)
            if actual_size != size:
                raise OpenSSFClientError(self._err("OSF_FILE_CHANGED_DURING_SCAN", "Local snapshot file changed while being read", context={"path": str(p), "rel": rel, "size_before": size, "bytes_read": actual_size}))
            digest = sha256_bytes(data)
            hash_entries.append((rel, actual_size, digest))
            if not rel.endswith(".json"):
                continue
            rel_norm = _normalize_npm_record_path(rel)
            if rel_norm is None:
                continue
            record_count += 1
            rec, rec_errs = self._parse_mal_record(rel_norm, data)
            for e in rec_errs:
                (warnings if e.code in {"OSF_INVALID_FIELD"} else errors).append(e.to_dict())
            if rec is None:
                inferred = self._infer_package_from_path(rel_norm)
                if inferred:
                    invalid_reason = next((e.code for e in rec_errs if e.code != "OSF_INVALID_FIELD"), "OSF_INVALID_RECORD")
                    records_by_package.setdefault(inferred, []).append({
                        "record_id": "__INVALID__",
                        "ecosystem": "npm",
                        "package_name": inferred,
                        "source_path": rel_norm,
                        "record_sha256": digest,
                        "modified": None,
                        "published": None,
                        "withdrawn": None,
                        "aliases": [],
                        "summary": None,
                        "details": None,
                        "affected_versions": [],
                        "has_ranges": False,
                        "affected_entries": [],
                        "withdrawn_path": _is_withdrawn_source_path(rel_norm),
                        "origins": [],
                        "references": [],
                        "_invalid_record": True,
                        "_invalid_reason": invalid_reason,
                    })
                continue
            npm_record_count += 1
            records_by_package.setdefault(rec.package_name, []).append(rec.to_dict())
        for pkg in list(records_by_package.keys()):
            records_by_package[pkg].sort(key=lambda r: (r.get("record_id") or "", r.get("source_path") or "", r.get("modified") or ""))
        snapshot_id = self._snapshot_id_from_entries(hash_entries)
        meta_dict = {
            "source_repo": OFFICIAL_REPO,
            "snapshot_ref_requested": None,
            "resolved_commit_sha": None,
            "commit_sha_provenance": None,
            "snapshot_id": snapshot_id,
            "retrieved_at": self._now(),
            "source_kind": "local_path",
            "source_location": str(snapshot_path),
            "archive_sha256": None,
            "index_sha256": None,
            "npm_record_count": npm_record_count,
            "license": "Apache-2.0",
            "archive_retained": False,
        }
        index = {
            "index_schema_version": INDEX_SCHEMA_VERSION,
            "snapshot": meta_dict,
            "generated_at": self._now(),
            "record_count_scanned": record_count,
            "npm_record_count_indexed": npm_record_count,
            "packages": {k: records_by_package[k] for k in sorted(records_by_package.keys())},
            "errors": errors,
            "warnings": warnings,
        }
        index_sha = compute_index_sha256(index)
        meta = SnapshotMetadata(**{k: v for k, v in meta_dict.items() if k != "index_sha256"}, index_sha256=index_sha)
        index["snapshot"] = meta.to_dict()
        self._ensure_valid_snapshot_metadata(index["snapshot"], computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
        if self._cache_write_enabled():
            self._persist_snapshot(snapshot_id, manifest=meta.to_dict(), index=index, tar_bytes=None)
        return index, meta, []

    def _load_snapshot_from_local_path(self, snapshot_path: Path) -> tuple[dict[str, Any], SnapshotMetadata, list[ErrorRecord]]:
        warnings: list[ErrorRecord] = []
        if snapshot_path.is_symlink():
            raise OpenSSFClientError(self._err("OSF_UNSAFE_LOCAL_PATH", "Local snapshot root must not be a symlink", context={"path": str(snapshot_path)}))
        if not snapshot_path.exists():
            raise OpenSSFClientError(self._err("OSF_SNAPSHOT_NOT_FOUND", "Snapshot path does not exist", context={"snapshot_path": str(snapshot_path)}))
        if snapshot_path.is_file():
            if snapshot_path.name.endswith((".tar.gz", ".tgz")):
                tar_bytes = _read_bounded_bytes(snapshot_path, self.max_download_bytes)
                archive_sha = f"sha256:{sha256_bytes(tar_bytes)}"
                snapshot_id = f"local-archive-{sha256_bytes(tar_bytes)[:16]}"
                meta_dict = {
                    "source_repo": OFFICIAL_REPO,
                    "snapshot_ref_requested": None,
                    "resolved_commit_sha": None,
                    "commit_sha_provenance": None,
                    "snapshot_id": snapshot_id,
                    "retrieved_at": self._now(),
                    "source_kind": "local_archive",
                    "source_location": str(snapshot_path),
                    "archive_sha256": archive_sha,
                    "license": "Apache-2.0",
                    "archive_retained": bool(self.retain_raw_snapshot),
                }
                index = self.build_index_from_archive_bytes(tar_bytes, snapshot_meta=meta_dict)
                meta = SnapshotMetadata(**{**meta_dict, "index_sha256": None, "npm_record_count": index.get("npm_record_count_indexed", 0)})
                index["snapshot"] = meta.to_dict()
                index_sha = compute_index_sha256(index)
                meta.index_sha256 = index_sha
                index["snapshot"]["index_sha256"] = index_sha
                self._ensure_valid_snapshot_metadata(index["snapshot"], computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
                if self._cache_write_enabled():
                    self._persist_snapshot(snapshot_id, manifest=meta.to_dict(), index=index, tar_bytes=tar_bytes if self.retain_raw_snapshot else None)
                return index, meta, warnings
            if snapshot_path.suffix == ".json":
                obj = self._read_json(snapshot_path, self.max_index_bytes)
                if "snapshot" in obj and ("packages" in obj or "index_schema_version" in obj):
                    manifest = obj.get("snapshot")
                    index_sha = compute_index_sha256(obj)
                    self._ensure_valid_index_schema(obj, source_location=str(snapshot_path), snapshot_id=manifest.get("snapshot_id") if isinstance(manifest, dict) else None)
                    self._ensure_valid_snapshot_metadata(manifest, computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
                    meta = SnapshotMetadata(
                        source_repo=manifest["source_repo"],
                        snapshot_ref_requested=manifest.get("snapshot_ref_requested"),
                        resolved_commit_sha=manifest.get("resolved_commit_sha"),
                        commit_sha_provenance=manifest.get("commit_sha_provenance"),
                        snapshot_id=manifest["snapshot_id"],
                        retrieved_at=manifest.get("retrieved_at"),
                        source_kind="local_index",
                        source_location=str(snapshot_path),
                        archive_sha256=manifest.get("archive_sha256"),
                        index_sha256=index_sha,
                        npm_record_count=_validate_npm_record_count_indexed(obj, default=0, path=snapshot_path, snapshot_id=manifest["snapshot_id"] if isinstance(manifest, dict) else None),
                        license=manifest["license"],
                        archive_retained=manifest["archive_retained"],
                    )
                    return obj, meta, warnings
                if "snapshot_id" in obj:
                    if not self._cache_enabled():
                        raise OpenSSFClientError(self._err("OSF_CACHE_MISS", "Snapshot pointer requires an enabled verified cache", context={"snapshot_id": str(obj["snapshot_id"])}))
                    return self._load_cached_snapshot(str(obj["snapshot_id"]))
                raise OpenSSFClientError(self._err("OSF_INVALID_FORMAT", "Unsupported JSON snapshot file format", context={"snapshot_path": str(snapshot_path)}))
            raise OpenSSFClientError(self._err("OSF_UNSUPPORTED_SNAPSHOT", "Unsupported snapshot file type", context={"snapshot_path": str(snapshot_path)}))

        manifest_path = snapshot_path / "manifest.json"
        index_path = snapshot_path / "index.json"
        if index_path.exists():
            validated_files: dict[str, _LocalFileRef] = {}
            for ref in self._iter_local_tree_files(snapshot_path):
                if ref.rel in {"index.json", "manifest.json", "archive.tar.gz"}:
                    validated_files[ref.rel] = ref
            index_ref = validated_files.get("index.json")
            if index_ref is None:
                raise OpenSSFClientError(self._err("OSF_READ_ERROR", "Validated index.json is not a regular file", context={"snapshot_path": str(snapshot_path)}))
            index = self._read_json_from_validated_file(index_ref)
            manifest_ref = validated_files.get("manifest.json")
            manifest = self._read_json_from_validated_file(manifest_ref) if manifest_ref is not None else {}
            index_sha = compute_index_sha256(index)
            expected_index_sha = manifest.get("index_sha256")
            if not isinstance(expected_index_sha, str) or not expected_index_sha or expected_index_sha != index_sha:
                raise OpenSSFClientError(self._err("OSF_HASH_MISMATCH", "Index SHA-256 mismatch or missing manifest hash", context={"expected": expected_index_sha, "actual": index_sha, "snapshot_path": str(snapshot_path)}))
            self._ensure_valid_snapshot_metadata(manifest, label="manifest")
            index_snapshot = index.get("snapshot")
            self._ensure_valid_snapshot_metadata(index_snapshot, computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
            self._ensure_manifest_index_metadata_match(manifest, index_snapshot, snapshot_id=str(manifest["snapshot_id"]))
            self._ensure_valid_index_schema(index, source_location=str(snapshot_path), snapshot_id=str(manifest["snapshot_id"]))
            archive_retained = manifest["archive_retained"]
            warnings.extend(self._verify_validated_archive_sha(str(manifest["snapshot_id"]), validated_files.get("archive.tar.gz"), snapshot_path / "archive.tar.gz", manifest.get("archive_sha256"), archive_retained=archive_retained, source_location=str(snapshot_path)))
            meta = SnapshotMetadata(
                source_repo=manifest["source_repo"],
                snapshot_ref_requested=manifest.get("snapshot_ref_requested"),
                resolved_commit_sha=manifest.get("resolved_commit_sha"),
                commit_sha_provenance=manifest.get("commit_sha_provenance"),
                snapshot_id=manifest["snapshot_id"],
                retrieved_at=manifest.get("retrieved_at"),
                source_kind=manifest["source_kind"],
                source_location=str(snapshot_path),
                archive_sha256=manifest.get("archive_sha256"),
                index_sha256=index_sha,
                npm_record_count=_validate_npm_record_count_indexed(index, default=manifest["npm_record_count"], path=index_ref.path, snapshot_id=str(manifest["snapshot_id"])),
                license=manifest["license"],
                archive_retained=archive_retained,
            )
            return index, meta, warnings
        return self._load_snapshot_from_directory_tree(snapshot_path)

    def load_snapshot(self, *, snapshot_path: str | Path | None = None, snapshot_ref: str | None = None, refresh: bool = False) -> tuple[dict[str, Any], SnapshotMetadata, list[ErrorRecord]]:
        """Load a pinned OpenSSF snapshot.

        Priority: explicit local snapshot_path; then cached snapshot_ref; then download snapshot_ref (online+allowed).
        Integrity mismatches are never retried or treated as no-match.
        """
        if not isinstance(refresh, bool):
            raise OpenSSFClientConfigurationError("OSF_CONFIG_INVALID_REFRESH", "refresh must be a boolean")
        if snapshot_path is not None:
            local_path = Path(snapshot_path)
            return self._load_snapshot_from_local_path(local_path)
        if not snapshot_ref:
            raise OpenSSFClientError(self._err("OSF_SNAPSHOT_REQUIRED", "A pinned snapshot_path or snapshot_ref is required for S4"))

        try:
            commit_sha = validate_snapshot_ref(snapshot_ref)
        except ValueError as exc:
            raise OpenSSFClientError(self._err("OSF_INVALID_SNAPSHOT_REF", "snapshot_ref must be a 40-character git commit SHA", context={"snapshot_ref": snapshot_ref})) from exc

        snapshot_id = f"ref-{sha256_bytes(commit_sha.encode('utf-8'))[:16]}"
        if self._cache_enabled() and not refresh and self._manifest_path(snapshot_id).exists() and self._index_path(snapshot_id).exists():
            return self._load_cached_snapshot(snapshot_id)

        if self.offline:
            raise OpenSSFClientError(self._err("OSF_OFFLINE_CACHE_MISS", "Offline mode enabled and no cached OpenSSF snapshot is available", context={"snapshot_ref": commit_sha, "snapshot_id": snapshot_id}, retryable=False))

        tar_bytes = self._download_archive(commit_sha)
        archive_sha = f"sha256:{sha256_bytes(tar_bytes)}"
        meta_dict = {
            "source_repo": OFFICIAL_REPO,
            "snapshot_ref_requested": commit_sha,
            "resolved_commit_sha": None,
            "commit_sha_provenance": COMMIT_SHA_PROVENANCE_REQUESTED_UNVERIFIED,
            "snapshot_id": snapshot_id,
            "retrieved_at": self._now(),
            "source_kind": "downloaded_archive",
            "source_location": f"{OFFICIAL_CODELOAD}/{commit_sha}",
            "archive_sha256": archive_sha,
            "license": "Apache-2.0",
            "archive_retained": bool(self.retain_raw_snapshot),
        }
        index = self.build_index_from_archive_bytes(tar_bytes, snapshot_meta=meta_dict)
        self._ensure_valid_index_schema(index, source_location=meta_dict["source_location"], snapshot_id=snapshot_id)
        meta = SnapshotMetadata(**{**meta_dict, "index_sha256": None, "npm_record_count": index.get("npm_record_count_indexed", 0)})
        index["snapshot"] = meta.to_dict()
        index_sha = compute_index_sha256(index)
        meta.index_sha256 = index_sha
        index["snapshot"]["index_sha256"] = index_sha
        self._ensure_valid_snapshot_metadata(index["snapshot"], computed_index_sha=index_sha, strict_index_sha=True, label="index_snapshot")
        if self._cache_write_enabled():
            self._persist_snapshot(snapshot_id, manifest=meta.to_dict(), index=index, tar_bytes=tar_bytes)
        return index, meta, []
