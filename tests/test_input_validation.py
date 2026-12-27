import json
import os
from pathlib import Path

import pytest

from dep_risk.input_validation import (
    LOCKFILE_INVALID_JSON,
    LOCKFILE_INVALID_STRUCTURE,
    LOCKFILE_NOT_FOUND,
    LOCKFILE_PACKAGES_MISSING,
    LOCKFILE_UNREADABLE,
    LOCKFILE_VERSION_MISSING,
    LOCKFILE_VERSION_UNSUPPORTED,
    MANIFEST_INVALID_JSON,
    MANIFEST_INVALID_STRUCTURE,
    MANIFEST_NOT_FOUND,
    MANIFEST_UNREADABLE,
    PROJECT_DIR_NOT_FOUND,
    PROJECT_PATH_INVALID,
    ROOT_PACKAGE_ENTRY_MISSING,
    UNSUPPORTED_PACKAGE_MANAGER_FORMAT,
    MANIFEST_FIELD_INVALID,
    PACKAGE_ENTRY_INVALID,
    validate_project_inputs,
)


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _make_project(tmp_path: Path, *, lockfile_version=3, include_root=True, manifest=None, lockfile=None) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    manifest_data = {"name": "demo", "version": "1.0.0"} if manifest is None else manifest
    if isinstance(manifest_data, str):
        (project / "package.json").write_text(manifest_data, encoding="utf-8")
    else:
        _write_json(project / "package.json", manifest_data)

    if lockfile is None:
        packages = {}
        if include_root:
            packages[""] = {"name": "demo", "version": "1.0.0"}
        packages["node_modules/dep"] = {"version": "1.2.3"}
        lockfile_data = {"name": "demo", "lockfileVersion": lockfile_version, "packages": packages}
    else:
        lockfile_data = lockfile

    if isinstance(lockfile_data, str):
        (project / "package-lock.json").write_text(lockfile_data, encoding="utf-8")
    else:
        _write_json(project / "package-lock.json", lockfile_data)
    return project


def test_valid_lockfile_v2(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=2)
    result = validate_project_inputs(project)
    assert result.is_valid
    assert result.status == "valid"
    assert result.lockfile_version == 2
    assert result.errors == []
    assert result.error_codes == []
    assert result.manifest_path.endswith("package.json")
    assert result.lockfile_path.endswith("package-lock.json")


def test_valid_lockfile_v3(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=3)
    result = validate_project_inputs(project)
    assert result.is_valid
    assert result.lockfile_version == 3
    assert result.errors == []


def test_missing_package_json(tmp_path: Path):
    project = _make_project(tmp_path)
    (project / "package.json").unlink()
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert MANIFEST_NOT_FOUND in result.error_codes


def test_missing_package_lock_json(tmp_path: Path):
    project = _make_project(tmp_path)
    (project / "package-lock.json").unlink()
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_NOT_FOUND in result.error_codes


def test_invalid_json_manifest(tmp_path: Path):
    project = _make_project(tmp_path, manifest="{not-json")
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert MANIFEST_INVALID_JSON in result.error_codes


def test_invalid_json_lockfile(tmp_path: Path):
    project = _make_project(tmp_path, lockfile="{not-json")
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_INVALID_JSON in result.error_codes


def test_unsupported_lockfile_version(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=1)
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_VERSION_UNSUPPORTED in result.error_codes


def test_missing_packages_object(tmp_path: Path):
    project = _make_project(tmp_path, lockfile={"name": "demo", "lockfileVersion": 3})
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_PACKAGES_MISSING in result.error_codes


def test_missing_root_packages_entry_is_warning(tmp_path: Path):
    project = _make_project(tmp_path, include_root=False)
    result = validate_project_inputs(project)
    assert result.is_valid
    assert ROOT_PACKAGE_ENTRY_MISSING in result.warning_codes
    assert result.errors == []


def test_invalid_project_directory(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    result = validate_project_inputs(missing)
    assert not result.is_valid
    assert PROJECT_DIR_NOT_FOUND in result.error_codes


def test_project_path_is_file_not_directory(tmp_path: Path):
    file_path = tmp_path / "not-a-dir"
    file_path.write_text("x", encoding="utf-8")
    result = validate_project_inputs(file_path)
    assert not result.is_valid
    assert PROJECT_PATH_INVALID in result.error_codes


def test_empty_project_path():
    result = validate_project_inputs("")
    assert not result.is_valid
    assert PROJECT_PATH_INVALID in result.error_codes


def test_malformed_manifest_structure(tmp_path: Path):
    project = _make_project(tmp_path, manifest=["not", "an", "object"])
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert MANIFEST_INVALID_STRUCTURE in result.error_codes


def test_malformed_lockfile_structure(tmp_path: Path):
    project = _make_project(tmp_path, lockfile=["not", "an", "object"])
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_INVALID_STRUCTURE in result.error_codes


def test_lockfile_version_missing(tmp_path: Path):
    project = _make_project(tmp_path, lockfile={"packages": {"": {"name": "demo"}}})
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_VERSION_MISSING in result.error_codes


def test_packages_must_be_object(tmp_path: Path):
    project = _make_project(tmp_path, lockfile={"lockfileVersion": 3, "packages": []})
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_INVALID_STRUCTURE in result.error_codes


def test_unsupported_package_manager_format_detected(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write_json(project / "package.json", {"name": "demo", "version": "1.0.0"})
    (project / "yarn.lock").write_text("# yarn\n", encoding="utf-8")
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert UNSUPPORTED_PACKAGE_MANAGER_FORMAT in result.error_codes
    assert LOCKFILE_NOT_FOUND in result.error_codes


def test_invalid_manifest_optional_fields_warn(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": ["bad"]},
    )
    result = validate_project_inputs(project)
    assert result.is_valid
    assert MANIFEST_FIELD_INVALID in result.warning_codes


def test_invalid_package_entries_warn(tmp_path: Path):
    project = _make_project(
        tmp_path,
        lockfile={
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/bad": "not-an-object",
            },
        },
    )
    result = validate_project_inputs(project)
    assert result.is_valid
    assert PACKAGE_ENTRY_INVALID in result.warning_codes


def test_manifest_path_is_directory_unreadable(tmp_path: Path):
    project = _make_project(tmp_path)
    manifest = project / "package.json"
    manifest.unlink()
    manifest.mkdir()
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert MANIFEST_UNREADABLE in result.error_codes


def test_lockfile_path_is_directory_unreadable(tmp_path: Path):
    project = _make_project(tmp_path)
    lockfile = project / "package-lock.json"
    lockfile.unlink()
    lockfile.mkdir()
    result = validate_project_inputs(project)
    assert not result.is_valid
    assert LOCKFILE_UNREADABLE in result.error_codes


def test_result_to_dict_contains_required_fields(tmp_path: Path):
    project = _make_project(tmp_path)
    result = validate_project_inputs(project)
    data = result.to_dict()
    assert data["validation_status"] == "valid"
    assert data["project_path"] == str(project)
    assert data["manifest_path"] == str(project / "package.json")
    assert data["lockfile_path"] == str(project / "package-lock.json")
    assert data["lockfile_version"] == 3
    assert data["errors"] == []
    assert data["warnings"] == []
    assert data["error_codes"] == []
    assert data["warning_codes"] == []



def test_none_project_path():
    result = validate_project_inputs(None)  # type: ignore[arg-type]
    assert not result.is_valid
    assert result.error_codes == [PROJECT_PATH_INVALID]


def test_invalid_project_path_type():
    result = validate_project_inputs(123)  # type: ignore[arg-type]
    assert not result.is_valid
    assert result.error_codes == [PROJECT_PATH_INVALID]


def test_package_entry_missing_version_warns(tmp_path: Path):
    project = _make_project(
        tmp_path,
        lockfile={
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/missing": {"resolved": "https://example.com/missing.tgz"},
            },
        },
    )
    result = validate_project_inputs(project)
    assert result.is_valid
    assert PACKAGE_ENTRY_INVALID in result.warning_codes
    assert any(
        issue.field == "packages['node_modules/missing'].version" and "missing version" in issue.message
        for issue in result.warnings
    )


def test_package_entry_empty_version_warns(tmp_path: Path):
    project = _make_project(
        tmp_path,
        lockfile={
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/empty": {"version": ""},
            },
        },
    )
    result = validate_project_inputs(project)
    assert result.is_valid
    assert PACKAGE_ENTRY_INVALID in result.warning_codes
    assert any(issue.field == "packages['node_modules/empty'].version" for issue in result.warnings)


def test_package_entry_non_string_version_warns(tmp_path: Path):
    project = _make_project(
        tmp_path,
        lockfile={
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/badver": {"version": 123},
            },
        },
    )
    result = validate_project_inputs(project)
    assert result.is_valid
    assert PACKAGE_ENTRY_INVALID in result.warning_codes
    assert any(issue.field == "packages['node_modules/badver'].version" for issue in result.warnings)


def test_unsupported_lockfile_detection_only_when_package_lock_missing(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=3)
    (project / "yarn.lock").write_text("# yarn\n", encoding="utf-8")
    result = validate_project_inputs(project)
    assert result.is_valid
    assert UNSUPPORTED_PACKAGE_MANAGER_FORMAT not in result.error_codes
