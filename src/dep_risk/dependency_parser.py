"""Dependency parsing for npm lockfile v2/v3 (S2).

Consumes a validated S1 ValidationResult and normalizes installed dependency
records from package-lock.json. This module does not call OSV/OpenSSF, does not
perform risk scoring, and does not execute or install packages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from .constants import SUPPORTED_LOCKFILE_VERSIONS
from .input_validation import (
    LOCKFILE_INVALID_JSON,
    LOCKFILE_INVALID_STRUCTURE,
    LOCKFILE_PACKAGES_MISSING,
    LOCKFILE_UNREADABLE,
    LOCKFILE_VERSION_MISSING,
    LOCKFILE_VERSION_UNSUPPORTED,
    MANIFEST_INVALID_JSON,
    MANIFEST_INVALID_STRUCTURE,
    MANIFEST_UNREADABLE,
    PACKAGE_ENTRY_INVALID,
    ValidationIssue,
    ValidationResult,
)

PARSE_INPUT_INVALID = "PARSE_INPUT_INVALID"
DEPENDENCY_NAME_UNRESOLVABLE = "DEPENDENCY_NAME_UNRESOLVABLE"
DIRECTNESS_UNKNOWN = "DIRECTNESS_UNKNOWN"
ENVIRONMENT_UNKNOWN = "ENVIRONMENT_UNKNOWN"
ENVIRONMENT_CONFLICT = "ENVIRONMENT_CONFLICT"
PACKAGE_VERSION_MISSING = "PACKAGE_VERSION_MISSING"
PACKAGE_VERSION_INVALID = "PACKAGE_VERSION_INVALID"
PACKAGE_PATH_INVALID = "PACKAGE_PATH_INVALID"
DEPENDENCY_DEPTH_UNRESOLVABLE = "DEPENDENCY_DEPTH_UNRESOLVABLE"
LOCAL_LINK_UNRESOLVED = "LOCAL_LINK_UNRESOLVED"
PEER_NOT_INSTALLED = "PEER_NOT_INSTALLED"
MANIFEST_SECTION_CONFLICT = "MANIFEST_SECTION_CONFLICT"

_DIRECT = "direct"
_TRANSITIVE = "transitive"
_UNKNOWN = "unknown"
_ENV_PRODUCTION = "production"
_ENV_DEVELOPMENT = "development"
_ENV_OPTIONAL = "optional"
_ENV_UNKNOWN = "unknown"
_STATUS_VALID = "valid"
_STATUS_WARNING = "warning"
_STATUS_SKIPPED = "skipped_non_security_eligible"
_STATUS_INVALID = "invalid"


@dataclass
class DependencyRecord:
    package_name: str | None
    package_version: str | None
    package_path: str
    directness: str
    environment: str
    dependency_depth: int | None
    optional: bool | None
    dev_optional: bool
    is_local_link: bool
    link_target: str | None
    is_peer: bool
    is_installed: bool
    security_match_eligible: bool
    manifest_declared: bool | None
    name_resolution_source: str
    record_status: str
    warnings: list[ValidationIssue] = field(default_factory=list)
    source_flags: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "package_version": self.package_version,
            "package_path": self.package_path,
            "directness": self.directness,
            "environment": self.environment,
            "dependency_depth": self.dependency_depth,
            "optional": self.optional,
            "dev_optional": self.dev_optional,
            "is_local_link": self.is_local_link,
            "link_target": self.link_target,
            "is_peer": self.is_peer,
            "is_installed": self.is_installed,
            "security_match_eligible": self.security_match_eligible,
            "manifest_declared": self.manifest_declared,
            "name_resolution_source": self.name_resolution_source,
            "record_status": self.record_status,
            "warnings": [issue.to_dict() for issue in self.warnings],
            "warning_codes": [issue.code for issue in self.warnings],
            "source_flags": dict(self.source_flags),
        }


@dataclass
class DependencyParseResult:
    status: str
    project_path: str
    manifest_path: str
    lockfile_path: str
    lockfile_version: int | None
    records: list[DependencyRecord] = field(default_factory=list)
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)
    s1_warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return self.status == "parsed"

    @property
    def error_codes(self) -> list[str]:
        return [issue.code for issue in self.errors]

    @property
    def warning_codes(self) -> list[str]:
        return [issue.code for issue in self.warnings]

    def to_dict(self) -> dict[str, Any]:
        return {
            "parse_status": self.status,
            "project_path": self.project_path,
            "manifest_path": self.manifest_path,
            "lockfile_path": self.lockfile_path,
            "lockfile_version": self.lockfile_version,
            "records": [record.to_dict() for record in self.records],
            "errors": [issue.to_dict() for issue in self.errors],
            "warnings": [issue.to_dict() for issue in self.warnings],
            "s1_warnings": [issue.to_dict() for issue in self.s1_warnings],
            "error_codes": self.error_codes,
            "warning_codes": self.warning_codes,
            "dependency_count": len(self.records),
            "security_match_eligible_count": sum(1 for r in self.records if r.security_match_eligible),
        }


def _issue(code: str, message: str, *, path: Path | str | None = None, field_name: str | None = None) -> ValidationIssue:
    return ValidationIssue(code=code, message=message, path=str(path) if path is not None else None, field=field_name)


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
        return None, _issue(code, f"{kind} contains invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}", path=path)


def _manifest_dep_index(manifest: dict[str, Any]) -> tuple[dict[str, set[str]], list[str]]:
    index = {"dependencies": set(), "devDependencies": set(), "optionalDependencies": set()}
    invalid_sections: list[str] = []
    for field_name in index:
        if field_name not in manifest:
            continue
        value = manifest.get(field_name)
        if isinstance(value, dict):
            for key in value:
                if isinstance(key, str) and key:
                    index[field_name].add(key)
        else:
            invalid_sections.append(field_name)
    return index, invalid_sections


def _manifest_sections_for_name(name: str, index: dict[str, set[str]]) -> list[str]:
    return [section for section in ("dependencies", "devDependencies", "optionalDependencies") if name in index[section]]


def _extract_name_from_path(package_path: str) -> str | None:
    if not isinstance(package_path, str) or not package_path:
        return None
    marker = "node_modules/"
    if marker not in package_path:
        return None
    tail = package_path.rsplit(marker, 1)[-1]
    if not tail:
        return None
    parts = [part for part in tail.split("/") if part]
    if not parts:
        return None
    if parts[0].startswith("@"):
        if len(parts) >= 2 and parts[1]:
            return f"{parts[0]}/{parts[1]}"
        return None
    return parts[0]


def _compute_depth(package_path: str) -> tuple[int | None, ValidationIssue | None]:
    if not isinstance(package_path, str) or not package_path:
        return None, _issue(PACKAGE_PATH_INVALID, "Package path is missing or invalid.", field_name="packages")
    parts = package_path.split("/")
    if any(part == "" for part in parts):
        return None, _issue(DEPENDENCY_DEPTH_UNRESOLVABLE, f"Package path '{package_path}' is malformed; dependency depth is unknown.", field_name=f"packages[{package_path!r}]")
    depth = sum(1 for part in parts if part == "node_modules")
    if depth < 1:
        return None, _issue(DEPENDENCY_DEPTH_UNRESOLVABLE, f"Package path '{package_path}' does not contain a node_modules segment; dependency depth is unknown.", field_name=f"packages[{package_path!r}]")
    return depth, None


def _is_local_link(entry: dict[str, Any]) -> tuple[bool, str | None]:
    resolved = entry.get("resolved")
    link_target = resolved if isinstance(resolved, str) and resolved else None
    if entry.get("link") is True:
        return True, link_target
    if isinstance(resolved, str):
        lowered = resolved.lower()
        if lowered.startswith(("file:", "../", "./", "..\\", ".\\")):
            return True, link_target
    return False, link_target


def _normalize_version(entry: dict[str, Any]) -> str | None:
    version = entry.get("version")
    if isinstance(version, str) and version.strip():
        return version
    return None


def _is_peer(entry: dict[str, Any]) -> bool:
    return entry.get("peer") is True


def _is_installed_peer_without_version(entry: dict[str, Any]) -> bool:
    return _is_peer(entry) and _normalize_version(entry) is None


def _classify_directness(package_name: str | None, manifest_index: dict[str, set[str]], *, lockfile_path: Path, package_path: str, root_evidence_degraded: bool, invalid_manifest_sections: list[str]) -> tuple[str, bool | None, list[ValidationIssue], list[str]]:
    warnings: list[ValidationIssue] = []
    sections: list[str] = []
    if not package_name:
        warnings.append(_issue(DEPENDENCY_NAME_UNRESOLVABLE, f"Dependency name could not be resolved for '{package_path}'; directness is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        return _UNKNOWN, None, warnings, sections
    sections = _manifest_sections_for_name(package_name, manifest_index)
    if sections:
        return _DIRECT, True, warnings, sections
    manifest_declared = False
    # Invalid manifest sections mean we cannot be sure the package was not declared there.
    if invalid_manifest_sections:
        warnings.append(_issue(DIRECTNESS_UNKNOWN, f"Package '{package_name}' is not found in valid manifest sections, but manifest section(s) {invalid_manifest_sections!r} are invalid; directness is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        return _UNKNOWN, None, warnings, sections
    if root_evidence_degraded:
        warnings.append(_issue(DIRECTNESS_UNKNOWN, f"Package '{package_name}' is not declared in root manifest and root package metadata is missing or malformed; directness is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        return _UNKNOWN, manifest_declared, warnings, sections
    return _TRANSITIVE, manifest_declared, warnings, sections


def _classify_environment(*, directness: str, sections: list[str], entry: dict[str, Any], package_name: str | None, package_path: str, lockfile_path: Path) -> tuple[str, bool | None, bool, list[ValidationIssue]]:
    warnings: list[ValidationIssue] = []
    dev_flag = entry.get("dev") is True
    optional_flag = entry.get("optional") is True
    dev_optional_flag = entry.get("devOptional") is True

    if "optional" in entry:
        optional_meta: bool | None = optional_flag
    elif dev_optional_flag:
        optional_meta = True
    else:
        optional_meta = None

    # Approved: devOptional means development environment and optional dependency.
    if dev_optional_flag:
        if directness == _DIRECT:
            unique_sections = list(dict.fromkeys(sections))
            # Conflicting manifest evidence must not be silently ignored.
            if unique_sections == ["dependencies"] or len(unique_sections) > 1:
                warnings.append(_issue(ENVIRONMENT_CONFLICT, f"Package '{package_name or package_path}' has devOptional=true conflicting with direct manifest evidence ({unique_sections!r}); environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
                return _ENV_UNKNOWN, True, True, warnings
        return _ENV_DEVELOPMENT, True, True, warnings

    if dev_flag and optional_flag:
        warnings.append(_issue(ENVIRONMENT_CONFLICT, f"Package '{package_name or package_path}' has conflicting dev/optional flags without devOptional; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        return _ENV_UNKNOWN, True, False, warnings

    if directness == _DIRECT:
        unique_sections = list(dict.fromkeys(sections))
        if len(unique_sections) > 1:
            warnings.append(_issue(MANIFEST_SECTION_CONFLICT, f"Package '{package_name}' is declared in multiple manifest sections ({', '.join(unique_sections)}); environment is unknown.", path=lockfile_path, field_name="package.json"))
            return _ENV_UNKNOWN, optional_meta, dev_optional_flag, warnings
        if unique_sections == ["dependencies"]:
            if dev_flag or optional_flag:
                warnings.append(_issue(ENVIRONMENT_CONFLICT, f"Package '{package_name or package_path}' has direct production declaration conflicting with lockfile dev/optional flags; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
                return _ENV_UNKNOWN, (optional_meta if optional_meta is not None else False), dev_optional_flag, warnings
            return _ENV_PRODUCTION, (optional_meta if optional_meta is not None else False), dev_optional_flag, warnings
        if unique_sections == ["devDependencies"]:
            if optional_flag:
                warnings.append(_issue(ENVIRONMENT_CONFLICT, f"Package '{package_name or package_path}' has direct development declaration conflicting with optional flag; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
                return _ENV_UNKNOWN, True, dev_optional_flag, warnings
            return _ENV_DEVELOPMENT, (optional_meta if optional_meta is not None else False), dev_optional_flag, warnings
        if unique_sections == ["optionalDependencies"]:
            if dev_flag:
                warnings.append(_issue(ENVIRONMENT_CONFLICT, f"Package '{package_name or package_path}' has direct optional declaration conflicting with dev flag; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
                return _ENV_UNKNOWN, (optional_meta if optional_meta is not None else False), dev_optional_flag, warnings
            return _ENV_OPTIONAL, True, dev_optional_flag, warnings
        warnings.append(_issue(ENVIRONMENT_UNKNOWN, f"Package '{package_name or package_path}' is direct but manifest section evidence is insufficient; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        return _ENV_UNKNOWN, optional_meta, dev_optional_flag, warnings

    # Transitive/unknown directness: only explicit flags are reliable.
    if dev_flag:
        return _ENV_DEVELOPMENT, (optional_meta if optional_meta is not None else False), dev_optional_flag, warnings
    if optional_flag:
        return _ENV_OPTIONAL, True, dev_optional_flag, warnings

    # No explicit flags -> unknown (owner correction: do not assume production).
    warnings.append(_issue(ENVIRONMENT_UNKNOWN, f"Package '{package_name or package_path}' has no explicit dev/optional/devOptional evidence; environment is unknown.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
    return _ENV_UNKNOWN, optional_meta, dev_optional_flag, warnings


def _record_status_for(*, fatal_record: bool, security_match_eligible: bool, warnings: list[ValidationIssue]) -> str:
    if fatal_record:
        return _STATUS_INVALID
    if not security_match_eligible:
        return _STATUS_SKIPPED
    if warnings:
        return _STATUS_WARNING
    return _STATUS_VALID


def parse_dependencies(validation_result: ValidationResult) -> DependencyParseResult:
    if not isinstance(validation_result, ValidationResult):
        return DependencyParseResult(status="invalid", project_path="", manifest_path="", lockfile_path="", lockfile_version=None, errors=[_issue(PARSE_INPUT_INVALID, "S2 requires a ValidationResult input.")])

    project_path = validation_result.project_path
    manifest_path = Path(validation_result.manifest_path) if validation_result.manifest_path else Path("")
    lockfile_path = Path(validation_result.lockfile_path) if validation_result.lockfile_path else Path("")
    s1_warnings = list(validation_result.warnings)

    if not validation_result.is_valid:
        return DependencyParseResult(status="invalid", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=validation_result.lockfile_version, errors=[_issue(PARSE_INPUT_INVALID, "S2 parsing requires a valid S1 ValidationResult.")], warnings=list(s1_warnings), s1_warnings=s1_warnings)

    errors: list[ValidationIssue] = []
    warnings: list[ValidationIssue] = list(s1_warnings)

    manifest_data, manifest_err = _load_json_file(manifest_path, kind="manifest")
    if manifest_err:
        errors.append(manifest_err)
    lockfile_data, lockfile_err = _load_json_file(lockfile_path, kind="lockfile")
    if lockfile_err:
        errors.append(lockfile_err)
    if errors:
        return DependencyParseResult(status="invalid", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=validation_result.lockfile_version, errors=errors, warnings=warnings, s1_warnings=s1_warnings)

    if not isinstance(manifest_data, dict):
        return DependencyParseResult(status="invalid", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=validation_result.lockfile_version, errors=[_issue(MANIFEST_INVALID_STRUCTURE, "Manifest root must be a JSON object.", path=manifest_path)], warnings=warnings, s1_warnings=s1_warnings)
    if not isinstance(lockfile_data, dict):
        return DependencyParseResult(status="invalid", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=validation_result.lockfile_version, errors=[_issue(LOCKFILE_INVALID_STRUCTURE, "Lockfile root must be a JSON object.", path=lockfile_path)], warnings=warnings, s1_warnings=s1_warnings)

    lockfile_version = lockfile_data.get("lockfileVersion")
    if "lockfileVersion" not in lockfile_data:
        errors.append(_issue(LOCKFILE_VERSION_MISSING, "Lockfile is missing required 'lockfileVersion' field.", path=lockfile_path, field_name="lockfileVersion"))
    elif not isinstance(lockfile_version, int) or isinstance(lockfile_version, bool):
        errors.append(_issue(LOCKFILE_INVALID_STRUCTURE, "Lockfile 'lockfileVersion' must be an integer.", path=lockfile_path, field_name="lockfileVersion"))
    elif lockfile_version not in SUPPORTED_LOCKFILE_VERSIONS:
        errors.append(_issue(LOCKFILE_VERSION_UNSUPPORTED, f"Unsupported lockfileVersion {lockfile_version}; supported versions are v2 and v3.", path=lockfile_path, field_name="lockfileVersion"))

    if "packages" not in lockfile_data:
        errors.append(_issue(LOCKFILE_PACKAGES_MISSING, "Lockfile is missing required 'packages' object.", path=lockfile_path, field_name="packages"))
        packages = None
    else:
        packages = lockfile_data.get("packages")
        if not isinstance(packages, dict):
            errors.append(_issue(LOCKFILE_INVALID_STRUCTURE, "Lockfile 'packages' field must be a JSON object.", path=lockfile_path, field_name="packages"))
            packages = None

    if errors:
        return DependencyParseResult(status="invalid", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=lockfile_version if isinstance(lockfile_version, int) and not isinstance(lockfile_version, bool) else None, errors=errors, warnings=warnings, s1_warnings=s1_warnings)

    assert isinstance(packages, dict)
    manifest_index, invalid_manifest_sections = _manifest_dep_index(manifest_data)
    root_entry = packages.get("")
    root_entry_missing = "" not in packages
    root_entry_malformed = ("" in packages and not isinstance(root_entry, dict))
    root_evidence_degraded = root_entry_missing or root_entry_malformed
    if root_entry_malformed:
        warnings.append(_issue(PACKAGE_ENTRY_INVALID, "Root package entry ('') exists but is malformed; root metadata is not reliable evidence.", path=lockfile_path, field_name="packages['']"))

    records: list[DependencyRecord] = []
    for raw_path in sorted(packages.keys(), key=lambda x: str(x)):
        if raw_path == "":
            continue
        package_path = raw_path if isinstance(raw_path, str) else str(raw_path)
        entry = packages.get(raw_path)
        record_warnings: list[ValidationIssue] = []
        fatal_record = False

        if not isinstance(raw_path, str):
            record_warnings.append(_issue(PACKAGE_ENTRY_INVALID, "Lockfile packages contains a non-string entry key; entry is not usable.", path=lockfile_path, field_name="packages"))
            fatal_record = True

        if not isinstance(entry, dict):
            record_warnings.append(_issue(PACKAGE_ENTRY_INVALID, f"Lockfile packages entry '{package_path}' must be an object; entry is not usable.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
            depth, depth_warning = _compute_depth(package_path)
            if depth_warning:
                record_warnings.append(depth_warning)
            record = DependencyRecord(package_name=_extract_name_from_path(package_path), package_version=None, package_path=package_path, directness=_UNKNOWN, environment=_ENV_UNKNOWN, dependency_depth=depth, optional=None, dev_optional=False, is_local_link=False, link_target=None, is_peer=False, is_installed=False, security_match_eligible=False, manifest_declared=None, name_resolution_source="path" if _extract_name_from_path(package_path) else "unknown", record_status=_STATUS_INVALID, warnings=record_warnings, source_flags={})
            records.append(record)
            warnings.extend(record_warnings)
            continue

        depth, depth_warning = _compute_depth(package_path)
        if depth_warning:
            record_warnings.append(depth_warning)

        package_name = _extract_name_from_path(package_path)
        name_resolution_source = "path" if package_name else "unknown"
        if not package_name:
            raw_name = entry.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                package_name = raw_name.strip()
                name_resolution_source = "field"

        directness, manifest_declared, directness_warnings, sections = _classify_directness(package_name, manifest_index, lockfile_path=lockfile_path, package_path=package_path, root_evidence_degraded=root_evidence_degraded, invalid_manifest_sections=invalid_manifest_sections)
        record_warnings.extend(directness_warnings)

        is_local_link, link_target = _is_local_link(entry)
        is_peer = _is_peer(entry)
        version = _normalize_version(entry)
        peer_missing = _is_installed_peer_without_version(entry)

        if is_local_link:
            record_warnings.append(_issue(LOCAL_LINK_UNRESOLVED, f"Package '{package_name or package_path}' is a local/link dependency; it is not eligible for external vulnerability matching.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        if "version" not in entry:
            record_warnings.append(_issue(PACKAGE_VERSION_MISSING, f"Lockfile packages entry '{package_path}' is missing version; S2 must not treat it as a usable versioned dependency.", path=lockfile_path, field_name=f"packages[{package_path!r}].version"))
        elif version is None:
            record_warnings.append(_issue(PACKAGE_VERSION_INVALID, f"Lockfile packages entry '{package_path}' has invalid or empty version; S2 must not treat it as a usable versioned dependency.", path=lockfile_path, field_name=f"packages[{package_path!r}].version"))
        if peer_missing:
            record_warnings.append(_issue(PEER_NOT_INSTALLED, f"Package '{package_name or package_path}' is a peer dependency without an installed version; it is not an installed finding.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))

        environment, optional_meta, dev_optional_flag, env_warnings = _classify_environment(directness=directness, sections=sections, entry=entry, package_name=package_name, package_path=package_path, lockfile_path=lockfile_path)
        record_warnings.extend(env_warnings)
        if directness == _UNKNOWN and not any(w.code == DIRECTNESS_UNKNOWN for w in record_warnings):
            record_warnings.append(_issue(DIRECTNESS_UNKNOWN, f"Directness is unknown for '{package_name or package_path}'.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))
        if environment == _ENV_UNKNOWN and not any(w.code in {ENVIRONMENT_UNKNOWN, ENVIRONMENT_CONFLICT, MANIFEST_SECTION_CONFLICT} for w in record_warnings):
            record_warnings.append(_issue(ENVIRONMENT_UNKNOWN, f"Environment is unknown for '{package_name or package_path}'.", path=lockfile_path, field_name=f"packages[{package_path!r}]"))

        security_match_eligible = (isinstance(package_name, str) and bool(package_name.strip()) and version is not None and not is_local_link and not peer_missing)
        is_installed = version is not None and not peer_missing
        record_status = _record_status_for(fatal_record=fatal_record, security_match_eligible=security_match_eligible, warnings=record_warnings)

        source_flags = {
            "dev": entry.get("dev") if "dev" in entry else None,
            "optional": entry.get("optional") if "optional" in entry else None,
            "devOptional": entry.get("devOptional") if "devOptional" in entry else None,
            "peer": entry.get("peer") if "peer" in entry else None,
            "link": entry.get("link") if "link" in entry else None,
            "resolved": entry.get("resolved") if "resolved" in entry else None,
        }

        records.append(DependencyRecord(package_name=package_name, package_version=version, package_path=package_path, directness=directness, environment=environment, dependency_depth=depth, optional=optional_meta, dev_optional=dev_optional_flag, is_local_link=is_local_link, link_target=link_target, is_peer=is_peer, is_installed=is_installed, security_match_eligible=security_match_eligible, manifest_declared=manifest_declared, name_resolution_source=name_resolution_source, record_status=record_status, warnings=record_warnings, source_flags=source_flags))
        warnings.extend(record_warnings)

    return DependencyParseResult(status="parsed", project_path=project_path, manifest_path=str(manifest_path), lockfile_path=str(lockfile_path), lockfile_version=lockfile_version if isinstance(lockfile_version, int) and not isinstance(lockfile_version, bool) else None, records=records, errors=[], warnings=warnings, s1_warnings=s1_warnings)
