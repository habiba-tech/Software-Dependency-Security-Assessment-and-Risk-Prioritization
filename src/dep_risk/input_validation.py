"""Input validation for npm project files (S1).

Validates project inputs before dependency parsing. This module does not parse
dependency graphs, classify dependencies, call OSV/OpenSSF, or score risk.

Limitations (S1 scope):
- JSON is parsed with standard ``json.loads()``; duplicate JSON keys cannot be
  detected/flagged after parsing because later values overwrite earlier ones.
- Unsupported package-manager/lockfile format detection is only performed when
  ``package-lock.json`` is missing. This module does not introduce conflict
  rules for coexisting lockfiles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from .constants import SUPPORTED_LOCKFILE_VERSIONS

MANIFEST_FILENAME = "package.json"
LOCKFILE_FILENAME = "package-lock.json"
KNOWN_UNSUPPORTED_LOCKFILES = (
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
)

# Fatal error codes
PROJECT_PATH_INVALID = "PROJECT_PATH_INVALID"
PROJECT_DIR_NOT_FOUND = "PROJECT_DIR_NOT_FOUND"
MANIFEST_NOT_FOUND = "MANIFEST_NOT_FOUND"
MANIFEST_UNREADABLE = "MANIFEST_UNREADABLE"
MANIFEST_INVALID_JSON = "MANIFEST_INVALID_JSON"
MANIFEST_INVALID_STRUCTURE = "MANIFEST_INVALID_STRUCTURE"
LOCKFILE_NOT_FOUND = "LOCKFILE_NOT_FOUND"
LOCKFILE_UNREADABLE = "LOCKFILE_UNREADABLE"
LOCKFILE_INVALID_JSON = "LOCKFILE_INVALID_JSON"
LOCKFILE_INVALID_STRUCTURE = "LOCKFILE_INVALID_STRUCTURE"
LOCKFILE_VERSION_MISSING = "LOCKFILE_VERSION_MISSING"
LOCKFILE_VERSION_UNSUPPORTED = "LOCKFILE_VERSION_UNSUPPORTED"
LOCKFILE_PACKAGES_MISSING = "LOCKFILE_PACKAGES_MISSING"
UNSUPPORTED_PACKAGE_MANAGER_FORMAT = "UNSUPPORTED_PACKAGE_MANAGER_FORMAT"

# Nonfatal warning codes
ROOT_PACKAGE_ENTRY_MISSING = "ROOT_PACKAGE_ENTRY_MISSING"
PACKAGE_ENTRY_INVALID = "PACKAGE_ENTRY_INVALID"
MANIFEST_FIELD_INVALID = "MANIFEST_FIELD_INVALID"


@dataclass(frozen=True)
class ValidationIssue:
    """A deterministic validation error or warning."""

    code: str
    message: str
    path: str | None = None
    field: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "field": self.field,
        }


@dataclass
class ValidationResult:
    """Structured result for project input validation."""

    status: str
    project_path: str
    manifest_path: str
    lockfile_path: str
    lockfile_version: int | None
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return self.status == "valid"

    @property
    def error_codes(self) -> list[str]:
        return [issue.code for issue in self.errors]

    @property
    def warning_codes(self) -> list[str]:
        return [issue.code for issue in self.warnings]

    def to_dict(self) -> dict[str, Any]:
        return {
            "validation_status": self.status,
            "project_path": self.project_path,
            "manifest_path": self.manifest_path,
            "lockfile_path": self.lockfile_path,
            "lockfile_version": self.lockfile_version,
            "errors": [issue.to_dict() for issue in self.errors],
            "warnings": [issue.to_dict() for issue in self.warnings],
            "error_codes": self.error_codes,
            "warning_codes": self.warning_codes,
        }


def _issue(
    code: str,
    message: str,
    *,
    path: Path | str | None = None,
    field_name: str | None = None,
) -> ValidationIssue:
    return ValidationIssue(
        code=code,
        message=message,
        path=str(path) if path is not None else None,
        field=field_name,
    )


def _load_json_file(path: Path, *, kind: str) -> tuple[Any | None, ValidationIssue | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        code = MANIFEST_UNREADABLE if kind == "manifest" else LOCKFILE_UNREADABLE
        return None, _issue(code, f"{kind} is not readable: {exc}", path=path)

    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        code = MANIFEST_INVALID_JSON if kind == "manifest" else LOCKFILE_INVALID_JSON
        return None, _issue(
            code,
            f"{kind} contains invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
            path=path,
        )


def _validate_manifest_fields(manifest: dict[str, Any], manifest_path: Path) -> list[ValidationIssue]:
    warnings: list[ValidationIssue] = []
    for field_name in ("dependencies", "devDependencies", "optionalDependencies"):
        if field_name in manifest and not isinstance(manifest[field_name], dict):
            warnings.append(
                _issue(
                    MANIFEST_FIELD_INVALID,
                    f"Manifest field '{field_name}' must be an object when present; treating as missing.",
                    path=manifest_path,
                    field_name=field_name,
                )
            )
    for field_name in ("name", "version"):
        if field_name in manifest and not isinstance(manifest[field_name], str):
            warnings.append(
                _issue(
                    MANIFEST_FIELD_INVALID,
                    f"Manifest field '{field_name}' must be a string when present.",
                    path=manifest_path,
                    field_name=field_name,
                )
            )
    return warnings


def _validate_packages_entries(packages: dict[str, Any], lockfile_path: Path) -> list[ValidationIssue]:
    """Emit nonfatal warnings for invalid package entries.

    Warnings distinguish invalid/missing-version entries so S2 can avoid treating
    them as usable versioned dependencies without implementing parsing here.
    """
    warnings: list[ValidationIssue] = []
    for key, value in packages.items():
        if not isinstance(key, str):
            warnings.append(
                _issue(
                    PACKAGE_ENTRY_INVALID,
                    "Lockfile packages contains a non-string entry key; entry will require later handling.",
                    path=lockfile_path,
                    field_name="packages",
                )
            )
            continue
        if not isinstance(value, dict):
            warnings.append(
                _issue(
                    PACKAGE_ENTRY_INVALID,
                    f"Lockfile packages entry '{key}' must be an object; entry will require later handling.",
                    path=lockfile_path,
                    field_name=f"packages[{key!r}]",
                )
            )
            continue
        if key == "":
            continue
        if "version" not in value:
            warnings.append(
                _issue(
                    PACKAGE_ENTRY_INVALID,
                    f"Lockfile packages entry '{key}' is missing version; S2 must not treat it as a usable versioned dependency.",
                    path=lockfile_path,
                    field_name=f"packages[{key!r}].version",
                )
            )
        elif not isinstance(value["version"], str) or not value["version"].strip():
            warnings.append(
                _issue(
                    PACKAGE_ENTRY_INVALID,
                    f"Lockfile packages entry '{key}' has invalid or empty version; S2 must not treat it as a usable versioned dependency.",
                    path=lockfile_path,
                    field_name=f"packages[{key!r}].version",
                )
            )
    return warnings


def validate_project_inputs(project_path: str | Path) -> ValidationResult:
    """Validate npm project inputs according to approved Phase 1 S1 rules."""

    errors: list[ValidationIssue] = []
    warnings: list[ValidationIssue] = []
    lockfile_version: int | None = None

    # Handle invalid project path inputs safely before constructing/using Path.
    if project_path is None:
        return ValidationResult(
            status="invalid",
            project_path="",
            manifest_path="",
            lockfile_path="",
            lockfile_version=None,
            errors=[_issue(PROJECT_PATH_INVALID, "Project path must not be None.")],
            warnings=warnings,
        )
    if not isinstance(project_path, (str, Path)):
        return ValidationResult(
            status="invalid",
            project_path=repr(project_path),
            manifest_path="",
            lockfile_path="",
            lockfile_version=None,
            errors=[_issue(PROJECT_PATH_INVALID, "Project path must be a path string or Path object.")],
            warnings=warnings,
        )
    if isinstance(project_path, str) and not project_path.strip():
        return ValidationResult(
            status="invalid",
            project_path=project_path,
            manifest_path="",
            lockfile_path="",
            lockfile_version=None,
            errors=[_issue(PROJECT_PATH_INVALID, "Project path must not be empty.")],
            warnings=warnings,
        )

    try:
        raw_path = Path(project_path)
    except (TypeError, ValueError, OSError) as exc:
        return ValidationResult(
            status="invalid",
            project_path=str(project_path),
            manifest_path="",
            lockfile_path="",
            lockfile_version=None,
            errors=[_issue(PROJECT_PATH_INVALID, f"Project path is invalid: {exc}")],
            warnings=warnings,
        )

    project_str = str(raw_path)
    manifest_path = raw_path / MANIFEST_FILENAME
    lockfile_path = raw_path / LOCKFILE_FILENAME

    if not raw_path.exists():
        errors.append(_issue(PROJECT_DIR_NOT_FOUND, f"Project directory does not exist: {raw_path}", path=raw_path))
    elif not raw_path.is_dir():
        errors.append(_issue(PROJECT_PATH_INVALID, f"Project path is not a directory: {raw_path}", path=raw_path))

    if errors:
        return ValidationResult(
            status="invalid",
            project_path=project_str,
            manifest_path=str(manifest_path),
            lockfile_path=str(lockfile_path),
            lockfile_version=None,
            errors=errors,
            warnings=warnings,
        )

    if not manifest_path.exists():
        errors.append(_issue(MANIFEST_NOT_FOUND, f"Required manifest not found: {manifest_path}", path=manifest_path))
    elif not manifest_path.is_file():
        errors.append(_issue(MANIFEST_UNREADABLE, f"Manifest path is not a file: {manifest_path}", path=manifest_path))
    else:
        loaded, err = _load_json_file(manifest_path, kind="manifest")
        if err:
            errors.append(err)
        elif not isinstance(loaded, dict):
            errors.append(_issue(MANIFEST_INVALID_STRUCTURE, "Manifest root must be a JSON object.", path=manifest_path))
        else:
            warnings.extend(_validate_manifest_fields(loaded, manifest_path))

    lockfile_data: dict[str, Any] | None = None
    if not lockfile_path.exists():
        # Unsupported lockfile detection currently occurs only when package-lock.json is missing.
        # No package-manager conflict rules are applied when package-lock.json exists.
        unsupported_found = [name for name in KNOWN_UNSUPPORTED_LOCKFILES if (raw_path / name).exists()]
        if unsupported_found:
            errors.append(
                _issue(
                    UNSUPPORTED_PACKAGE_MANAGER_FORMAT,
                    "Unsupported package-manager/lockfile format detected "
                    f"({', '.join(unsupported_found)}) while package-lock.json is missing. "
                    "This project supports package-lock.json v2/v3 only.",
                    path=raw_path,
                )
            )
        errors.append(_issue(LOCKFILE_NOT_FOUND, f"Required lockfile not found: {lockfile_path}", path=lockfile_path))
    elif not lockfile_path.is_file():
        errors.append(_issue(LOCKFILE_UNREADABLE, f"Lockfile path is not a file: {lockfile_path}", path=lockfile_path))
    else:
        loaded, err = _load_json_file(lockfile_path, kind="lockfile")
        if err:
            errors.append(err)
        elif not isinstance(loaded, dict):
            errors.append(_issue(LOCKFILE_INVALID_STRUCTURE, "Lockfile root must be a JSON object.", path=lockfile_path))
        else:
            lockfile_data = loaded

    if lockfile_data is not None:
        if "lockfileVersion" not in lockfile_data:
            errors.append(
                _issue(
                    LOCKFILE_VERSION_MISSING,
                    "Lockfile is missing required 'lockfileVersion' (supported: 2 or 3).",
                    path=lockfile_path,
                    field_name="lockfileVersion",
                )
            )
        else:
            version = lockfile_data.get("lockfileVersion")
            if not isinstance(version, int) or isinstance(version, bool):
                errors.append(
                    _issue(
                        LOCKFILE_VERSION_UNSUPPORTED,
                        f"Lockfile version must be an integer (supported: 2 or 3); got {version!r}.",
                        path=lockfile_path,
                        field_name="lockfileVersion",
                    )
                )
            elif version not in SUPPORTED_LOCKFILE_VERSIONS:
                errors.append(
                    _issue(
                        LOCKFILE_VERSION_UNSUPPORTED,
                        f"Unsupported lockfileVersion {version}. Supported versions: 2, 3.",
                        path=lockfile_path,
                        field_name="lockfileVersion",
                    )
                )
            else:
                lockfile_version = version

        if "packages" not in lockfile_data:
            errors.append(
                _issue(
                    LOCKFILE_PACKAGES_MISSING,
                    "Lockfile is missing required 'packages' object (lockfile v2/v3 source of truth).",
                    path=lockfile_path,
                    field_name="packages",
                )
            )
        else:
            packages = lockfile_data.get("packages")
            if not isinstance(packages, dict):
                errors.append(
                    _issue(
                        LOCKFILE_INVALID_STRUCTURE,
                        "Lockfile 'packages' must be a JSON object.",
                        path=lockfile_path,
                        field_name="packages",
                    )
                )
            else:
                if "" not in packages:
                    warnings.append(
                        _issue(
                            ROOT_PACKAGE_ENTRY_MISSING,
                            "Lockfile packages is missing root entry \"\"; validation is degraded for later dependency classification.",
                            path=lockfile_path,
                            field_name='packages[""]',
                        )
                    )
                warnings.extend(_validate_packages_entries(packages, lockfile_path))

    status = "invalid" if errors else "valid"
    return ValidationResult(
        status=status,
        project_path=project_str,
        manifest_path=str(manifest_path),
        lockfile_path=str(lockfile_path),
        lockfile_version=lockfile_version,
        errors=errors,
        warnings=warnings,
    )
