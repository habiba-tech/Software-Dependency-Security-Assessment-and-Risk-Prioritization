import json
from pathlib import Path

from dep_risk.input_validation import validate_project_inputs
from dep_risk.dependency_parser import (
    DEPENDENCY_NAME_UNRESOLVABLE,
    DIRECTNESS_UNKNOWN,
    ENVIRONMENT_CONFLICT,
    ENVIRONMENT_UNKNOWN,
    LOCAL_LINK_UNRESOLVED,
    MANIFEST_SECTION_CONFLICT,
    PACKAGE_ENTRY_INVALID,
    PACKAGE_VERSION_INVALID,
    PACKAGE_VERSION_MISSING,
    PARSE_INPUT_INVALID,
    PEER_NOT_INSTALLED,
    parse_dependencies,
)


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _make_project(tmp_path: Path, *, lockfile_version=3, include_root=True, manifest=None, lockfile=None) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    manifest_data = {"name": "demo", "version": "1.0.0"} if manifest is None else manifest
    _write_json(project / "package.json", manifest_data)
    if lockfile is None:
        packages = {}
        if include_root:
            packages[""] = {"name": "demo", "version": "1.0.0"}
        packages["node_modules/dep"] = {"version": "1.2.3"}
        lockfile_data = {"name": "demo", "lockfileVersion": lockfile_version, "packages": packages}
    else:
        lockfile_data = lockfile
    _write_json(project / "package-lock.json", lockfile_data)
    return project


def _record(result, path: str):
    for record in result.records:
        if record.package_path == path:
            return record
    raise AssertionError(f"record not found: {path}")


def test_parse_v2_lockfile(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=2)
    parsed = parse_dependencies(validate_project_inputs(project))
    assert parsed.is_valid
    assert parsed.lockfile_version == 2
    assert len(parsed.records) == 1


def test_parse_v3_lockfile(tmp_path: Path):
    project = _make_project(tmp_path, lockfile_version=3)
    parsed = parse_dependencies(validate_project_inputs(project))
    assert parsed.is_valid
    assert parsed.lockfile_version == 3


def test_rejects_invalid_s1_result(tmp_path: Path):
    bad = validate_project_inputs(tmp_path / "missing")
    parsed = parse_dependencies(bad)
    assert not parsed.is_valid
    assert parsed.error_codes == [PARSE_INPUT_INVALID]
    assert parsed.records == []


def test_direct_production_dependency(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"prod": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/prod": {"version": "1.0.0"}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    rec = _record(parsed, "node_modules/prod")
    assert rec.directness == "direct"
    assert rec.environment == "production"
    assert rec.dependency_depth == 1
    assert rec.security_match_eligible is True


def test_direct_development_dependency(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "devDependencies": {"tool": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/tool": {"version": "1.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/tool")
    assert rec.directness == "direct"
    assert rec.environment == "development"


def test_direct_optional_dependency(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "optionalDependencies": {"opt": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/opt": {"version": "1.0.0", "optional": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/opt")
    assert rec.directness == "direct"
    assert rec.environment == "optional"
    assert rec.optional is True


def test_transitive_no_flags_is_unknown_with_warning(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "2.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "transitive"
    assert rec.environment == "unknown"
    assert ENVIRONMENT_UNKNOWN in [w.code for w in rec.warnings]
    assert rec.security_match_eligible is True


def test_transitive_dev_flag_is_development(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "2.0.0", "dev": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "transitive"
    assert rec.environment == "development"


def test_devoptional_means_development_and_optional(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/mid": {"version": "1.0.0", "devOptional": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/mid")
    assert rec.environment == "development"
    assert rec.optional is True
    assert rec.dev_optional is True


def test_nested_dependency_depth(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/a/node_modules/b": {"version": "1.0.0", "dev": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/a/node_modules/b")
    assert rec.dependency_depth == 2
    assert rec.directness == "transitive"
    assert rec.environment == "development"


def test_same_package_multiple_paths_not_merged(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/a/node_modules/dup": {"version": "1.0.0", "dev": True}, "node_modules/b/node_modules/dup": {"version": "1.0.0", "dev": True}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    dups = [r for r in parsed.records if r.package_name == "dup"]
    assert len(dups) == 2
    assert {r.package_path for r in dups} == {"node_modules/a/node_modules/dup", "node_modules/b/node_modules/dup"}


def test_missing_version_preserved_as_skipped(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"noversion": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/noversion": {"resolved": "https://example"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/noversion")
    assert rec.package_version is None
    assert rec.security_match_eligible is False
    assert rec.record_status == "skipped_non_security_eligible"
    assert PACKAGE_VERSION_MISSING in [w.code for w in rec.warnings]


def test_empty_version_preserved_as_skipped(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/bad": {"version": ""}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/bad")
    assert rec.security_match_eligible is False
    assert PACKAGE_VERSION_INVALID in [w.code for w in rec.warnings]


def test_missing_root_entry_preserved_and_directness_unknown(tmp_path: Path):
    project = _make_project(
        tmp_path,
        include_root=False,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"a": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}},
    )
    validation = validate_project_inputs(project)
    parsed = parse_dependencies(validation)
    assert parsed.is_valid
    assert "ROOT_PACKAGE_ENTRY_MISSING" in [w.code for w in parsed.s1_warnings]
    rec = _record(parsed, "node_modules/a")
    assert rec.directness == "direct"
    project2 = tmp_path / "p2"
    project2.mkdir()
    _write_json(project2 / "package.json", {"name": "demo", "version": "1.0.0"})
    _write_json(project2 / "package-lock.json", {"name": "demo", "lockfileVersion": 3, "packages": {"node_modules/orphan": {"version": "1.0.0"}}})
    rec2 = _record(parse_dependencies(validate_project_inputs(project2)), "node_modules/orphan")
    assert rec2.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in rec2.warnings]


def test_deterministic_ordering(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/z": {"version": "1.0.0", "dev": True}, "node_modules/a": {"version": "1.0.0", "dev": True}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    assert [r.package_path for r in parsed.records] == ["node_modules/a", "node_modules/z"]


def test_non_node_modules_path_preserved_with_warning(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "packages/workspace": {"name": "ws", "version": "1.0.0", "link": True, "resolved": "packages/workspace"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "packages/workspace")
    assert rec.dependency_depth is None
    assert rec.is_local_link is True
    assert rec.security_match_eligible is False


def test_malformed_package_entry_preserved(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/bad": "not-an-object"}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    rec = _record(parsed, "node_modules/bad")
    assert rec.record_status == "invalid"
    assert rec.security_match_eligible is False


def test_manifest_section_conflict_unknown_warning(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"x": "^1.0.0"}, "devDependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/x": {"version": "1.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/x")
    assert rec.directness == "direct"
    assert rec.environment == "unknown"
    assert MANIFEST_SECTION_CONFLICT in [w.code for w in rec.warnings]


def test_scoped_package_name_extraction(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"@scope/pkg": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/@scope/pkg": {"version": "1.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/@scope/pkg")
    assert rec.package_name == "@scope/pkg"
    assert rec.dependency_depth == 1


def test_invalid_manifest_fields_preserved_as_s1_warning(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": ["bad"]},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "1.0.0"}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    assert parsed.is_valid
    assert "MANIFEST_FIELD_INVALID" in [w.code for w in parsed.s1_warnings]
    rec = _record(parsed, "node_modules/sub")
    # Invalid section means directness cannot be proven; do not guess transitive.
    assert rec.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in rec.warnings]


def test_unknown_directness_when_root_missing_and_not_declared(tmp_path: Path):
    project = tmp_path / "p3"
    project.mkdir()
    _write_json(project / "package.json", {"name": "demo", "version": "1.0.0"})
    _write_json(project / "package-lock.json", {"name": "demo", "lockfileVersion": 3, "packages": {"node_modules/sub": {"version": "1.0.0"}}})
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "unknown"
    assert rec.environment == "unknown"

def test_malformed_dependencies_section_makes_directness_unknown(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": ["bad"]},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "1.0.0"}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    rec = _record(parsed, "node_modules/sub")
    assert rec.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in rec.warnings]


def test_malformed_devdependencies_section_preserves_valid_dependency_directness(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"prod": "^1.0.0"}, "devDependencies": ["bad"]},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/prod": {"version": "1.0.0"}, "node_modules/sub": {"version": "2.0.0"}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    prod = _record(parsed, "node_modules/prod")
    sub = _record(parsed, "node_modules/sub")
    assert prod.directness == "direct"
    assert prod.environment == "production"
    assert sub.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in sub.warnings]


def test_malformed_optionaldependencies_section_makes_directness_unknown(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "optionalDependencies": "bad"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "1.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in rec.warnings]


def test_malformed_root_entry_degrades_directness_but_preserves_valid_manifest_direct(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"a": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": "bad", "node_modules/a": {"version": "1.0.0"}, "node_modules/orphan": {"version": "1.0.0"}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    assert parsed.is_valid
    assert PACKAGE_ENTRY_INVALID in [w.code for w in parsed.warnings]
    a = _record(parsed, "node_modules/a")
    orphan = _record(parsed, "node_modules/orphan")
    assert a.directness == "direct"
    assert orphan.directness == "unknown"
    assert DIRECTNESS_UNKNOWN in [w.code for w in orphan.warnings]


def test_direct_prod_with_dev_flag_is_unknown_conflict(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/x": {"version": "1.0.0", "dev": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/x")
    assert rec.directness == "direct"
    assert rec.environment == "unknown"
    assert ENVIRONMENT_CONFLICT in [w.code for w in rec.warnings]


def test_direct_dev_with_optional_flag_is_unknown_conflict(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "devDependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/x": {"version": "1.0.0", "optional": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/x")
    assert rec.environment == "unknown"
    assert ENVIRONMENT_CONFLICT in [w.code for w in rec.warnings]


def test_direct_optional_with_dev_flag_is_unknown_conflict(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "optionalDependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/x": {"version": "1.0.0", "dev": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/x")
    assert rec.environment == "unknown"
    assert ENVIRONMENT_CONFLICT in [w.code for w in rec.warnings]


def test_direct_prod_with_devoptional_conflict_is_unknown(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/x": {"version": "1.0.0", "devOptional": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/x")
    assert rec.environment == "unknown"
    assert rec.dev_optional is True
    assert rec.optional is True
    assert ENVIRONMENT_CONFLICT in [w.code for w in rec.warnings]


def test_transitive_dev_flag_still_development(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "1.0.0", "dev": True}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "transitive"
    assert rec.environment == "development"


def test_transitive_no_flags_still_unknown(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0"},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo"}, "node_modules/sub": {"version": "1.0.0"}}},
    )
    rec = _record(parse_dependencies(validate_project_inputs(project)), "node_modules/sub")
    assert rec.directness == "transitive"
    assert rec.environment == "unknown"
    assert ENVIRONMENT_UNKNOWN in [w.code for w in rec.warnings]

def test_direct_multiple_manifest_sections_with_devoptional_is_unknown_conflict(tmp_path: Path):
    project = _make_project(
        tmp_path,
        manifest={"name": "demo", "version": "1.0.0", "dependencies": {"x": "^1.0.0"}, "devDependencies": {"x": "^1.0.0"}},
        lockfile={"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo", "version": "1.0.0"}, "node_modules/x": {"version": "1.0.0", "devOptional": True}}},
    )
    parsed = parse_dependencies(validate_project_inputs(project))
    assert parsed.is_valid
    rec = _record(parsed, "node_modules/x")
    assert rec.directness == "direct"
    assert rec.environment == "unknown"
    assert rec.dev_optional is True
    assert rec.optional is True
    assert ENVIRONMENT_CONFLICT in [w.code for w in rec.warnings]
