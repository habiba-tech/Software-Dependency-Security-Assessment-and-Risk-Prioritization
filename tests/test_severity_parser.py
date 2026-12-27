from __future__ import annotations

import json

import pytest

from dep_risk.finding_models import (
    SEVERITY_ENTRY_STATUSES,
    SeverityEntryParse,
    SeverityParseDiagnostic,
)
from dep_risk.severity_parser import (
    ALLOWED_NUMERIC_KEYS,
    CVSS_V3_REFERENCE_HASHES,
    CVSS_V4_ATTRIBUTION,
    CVSS_V4_COMMIT_SHA,
    CVSS_V4_ENVIRONMENTAL_KEYS,
    CVSS_V4_LICENSE,
    CVSS_V4_LOOKUP,
    CVSS_V4_METRIC_ORDER,
    CVSS_V4_SUPPLEMENTAL_KEYS,
    CVSS_V4_VERIFIED_FILE_HASHES,
    parse_severity_entry,
    parse_vulnerability_severity,
    select_max_valid_severity,
)

NOT_RECOVERED_ORIGINAL_CASES: tuple[str, ...] = (
    "T3",
    "T5",
    "T8",
    "T9",
    "T10",
    "T11",
    "T12",
    "T13",
    "T15",
    "T16",
    "T17",
)

_V31_MS_U = (
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/"
    "MAV:X/MAC:X/MPR:L/MUI:X/MS:U"
)
_V31_MS_C = _V31_MS_U.replace("MS:U", "MS:C")
_V30_MS_U = _V31_MS_U.replace("CVSS:3.1", "CVSS:3.0", 1)
_V30_MS_C = _V31_MS_C.replace("CVSS:3.1", "CVSS:3.0", 1)
_T4_PREFIX = "CVSS:{version}/AV:P/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:H/E:H/RL:U/RC:U"
_T6_PREFIX = (
    "CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/"
    "E:U/RL:T/RC:U/CR:L/IR:L/AR:H/MAV:P/MAC:H/MPR:H/MUI:R/MS:C/"
    "MC:{mc}/MI:H/MA:H"
)
_V4_BASE = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
    "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)
_V4_SUPPLEMENTAL = "/S:P/AU:Y/R:A/V:D/RE:M/U:Red"


class TestCategoryARecoveredHistorical:
    """Recovered historical C9 cases only; unavailable originals are NOT RECOVERED."""

    def test_missing_original_cases_are_not_reconstructed(self):
        recovered = {"T1", "T2", "T4", "T6", "T7", "T14"}
        assert set(NOT_RECOVERED_ORIGINAL_CASES).isdisjoint(recovered)
        assert len(NOT_RECOVERED_ORIGINAL_CASES) == 11

    @pytest.mark.parametrize(
        ("vector", "expected"),
        [
            (_V31_MS_U, 8.8),
            (_V31_MS_C, 10.0),
            (_V30_MS_U, 8.8),
            (_V30_MS_C, 9.9),
        ],
    )
    def test_t1_t2_modified_scope(self, vector, expected):
        parsed = parse_severity_entry({"type": "CVSS_V3", "score": vector}, 0)
        assert parsed.status == "accepted"
        assert parsed.reason == "none"
        assert parsed.score == expected
        assert parsed.metric_version == vector.split("/", 1)[0].split(":", 1)[1]

    def test_t4_temporal_rounding_v30_vs_v31(self):
        v30 = parse_severity_entry(
            {"type": "CVSS_V3", "score": _T4_PREFIX.format(version="3.0")}, 0
        )
        v31 = parse_severity_entry(
            {"type": "CVSS_V3", "score": _T4_PREFIX.format(version="3.1")}, 0
        )
        assert v30.score_components["base_score"] == 5.0
        assert v30.score == 4.7
        assert v31.score == 4.6

    @pytest.mark.parametrize(
        ("version", "mc", "expected"),
        [
            ("3.0", "L", 5.6),
            ("3.1", "L", 5.6),
            ("3.0", "H", 5.5),
            ("3.1", "H", 5.6),
        ],
    )
    def test_t6_t7_environmental(self, version, mc, expected):
        vector = _T6_PREFIX.format(version=version, mc=mc)
        parsed = parse_severity_entry({"type": "CVSS_V3", "score": vector}, 0)
        assert parsed.status == "accepted"
        assert parsed.score == expected
        assert parsed.score_components["selected_component"] == "environmental_score"

    def test_t14_invalid_v4_vector_has_no_numeric_fallback(self):
        entry = {
            "type": "CVSS_V4",
            "cvssScore": 7.5,
            "score": (
                "CVSS:4.0/AV:F/AC:L/AT:N/PR:N/UI:N/"
                "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
            ),
        }
        parsed = parse_severity_entry(entry, 0)
        assert parsed.status == "rejected_invalid"
        assert parsed.reason == "invalid_vector"
        assert parsed.score is None
        assert parsed.numeric_fields == {"cvssScore": 7.5}


class TestCategoryBImplementationReference:
    """Newly created implementation and official-reference tests."""

    @pytest.mark.parametrize("key", ALLOWED_NUMERIC_KEYS)
    def test_numeric_allowlist(self, key):
        parsed = parse_severity_entry({"type": "CVSS_V3", key: 7.5}, 0)
        assert parsed.status == "accepted"
        assert parsed.reason == "none"
        assert parsed.score == 7.5
        assert parsed.source is None
        assert parsed.metric_version is None

    def test_numeric_equality_and_conflict(self):
        equal = parse_severity_entry(
            {"type": "CVSS_V3", "base_score": "7.5", "cvssScore": "7.50"}, 0
        )
        assert equal.status == "accepted"
        assert equal.score == 7.5
        conflict = parse_severity_entry(
            {"type": "CVSS_V3", "base_score": 7.5, "cvssScore": 7.6}, 0
        )
        assert conflict.status == "rejected_conflict"
        assert conflict.reason == "conflicting_numeric_fields"
        assert conflict.score is None

    @pytest.mark.parametrize(
        "bad",
        [
            True,
            False,
            None,
            float("nan"),
            float("inf"),
            float("-inf"),
            "7.5e0",
            "-1.0",
            "10.1",
            " 7.5",
            "7.5 ",
            "+7.5",
            "7.",
            ".5",
            "high",
            [],
        ],
    )
    def test_malformed_numeric_rejected(self, bad):
        parsed = parse_severity_entry({"type": "CVSS_V3", "score": bad}, 0)
        assert parsed.status == "rejected_invalid"
        assert parsed.reason == "malformed_numeric_field"
        assert parsed.score is None

    def test_numeric_only_key_rejects_vector_string(self):
        parsed = parse_severity_entry(
            {"type": "CVSS_V3", "base_score": "CVSS:3.1/" + _V31_MS_U[9:]}, 0
        )
        assert parsed.status == "rejected_invalid"
        assert parsed.reason == "malformed_numeric_field"

    def test_zero_and_missing_are_distinct(self):
        zero = parse_severity_entry({"type": "CVSS_V3", "score": 0}, 0)
        assert zero.status == "accepted"
        assert zero.score == 0.0
        missing = parse_vulnerability_severity([{"type": "CVSS_V3"}])
        assert missing.status == "no_valid_severity"
        assert missing.score is None

    def test_vector_numeric_agreement_conflict_and_no_fallback(self):
        agree = parse_severity_entry(
            {"type": "CVSS_V3", "score": _V31_MS_C, "base_score": "10.0"}, 0
        )
        assert agree.status == "accepted"
        assert agree.score == 10.0
        assert agree.source is None
        assert agree.metric_version == "3.1"

        conflict = parse_severity_entry(
            {"type": "CVSS_V3", "score": _V31_MS_C, "base_score": "9.8"}, 0
        )
        assert conflict.status == "rejected_conflict"
        assert conflict.reason == "numeric_vector_conflict"
        assert conflict.score is None

        no_fallback = parse_severity_entry(
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:Z", "base_score": "9.8"}, 0
        )
        assert no_fallback.status == "rejected_invalid"
        assert no_fallback.reason == "invalid_vector"
        assert no_fallback.score is None

    @pytest.mark.parametrize(
        ("entry", "status", "reason"),
        [
            (None, "rejected_invalid", "missing_or_non_dict_entry"),
            ("CVSS:3.1", "rejected_invalid", "missing_or_non_dict_entry"),
            ({"score": 7.5}, "rejected_invalid", "missing_type"),
            ({"type": "CVSS_V2", "score": 7.5}, "excluded_unsupported_type", "unsupported_type"),
            ({"type": "Ubuntu", "score": "high"}, "excluded_unsupported_type", "unsupported_type"),
            ({"type": "CVSS_V3"}, "rejected_invalid", "missing_score"),
            ({"type": "CVSS_V4", "score": _V31_MS_U}, "rejected_invalid", "type_version_mismatch"),
            ({"type": "CVSS_V3", "score": _V4_BASE}, "rejected_invalid", "type_version_mismatch"),
            ({"type": "CVSS_V3", "score": "CVSS:2.0/AV:N"}, "rejected_invalid", "unsupported_cvss_version"),
            ({"type": "CVSS_V4", "score": "CVSS:4.1/AV:N"}, "rejected_invalid", "unsupported_cvss_version"),
            ({"type": "CVSS_V4", "score": "CVSS:4.0"}, "rejected_invalid", "invalid_vector"),
        ],
    )
    def test_type_version_and_exclusion_diagnostics(self, entry, status, reason):
        parsed = parse_severity_entry(entry, 0)
        assert parsed.status == status
        assert parsed.reason == reason
        assert parsed.score is None

    def test_v3_validation_rejects_bad_vectors(self):
        vectors = [
            _V31_MS_U.replace("/AC:L", ""),
            _V31_MS_U + "/AC:H",
            _V31_MS_U.replace("AV:N", "AV:Z"),
            _V31_MS_U.replace("PR:N", "PR:U"),
            _V31_MS_U + "/UNKNOWN:X",
            _V31_MS_U + "/",
        ]
        for vector in vectors:
            parsed = parse_severity_entry({"type": "CVSS_V3", "score": vector}, 0)
            assert parsed.status == "rejected_invalid"
            assert parsed.reason == "invalid_vector"

    def test_v30_v31_rounding_divergence(self):
        prefix = (
            "CVSS:{version}/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:N/"
            "MI:H/MS:C/CR:H/IR:H"
        )
        v30 = parse_severity_entry(
            {"type": "CVSS_V3", "score": prefix.format(version="3.0")}, 0
        )
        v31 = parse_severity_entry(
            {"type": "CVSS_V3", "score": prefix.format(version="3.1")}, 0
        )
        assert v30.status == "accepted"
        assert v31.status == "accepted"
        assert v30.score == 7.6
        assert v31.score == 7.7

    @pytest.mark.parametrize(
        ("suffix", "score", "label", "supplemental"),
        [
            ("", 9.3, "CVSS-B", False),
            ("/E:P", 8.9, "CVSS-BT", False),
            ("/CR:L", 9.3, "CVSS-BE", False),
            ("/E:P/CR:L", 8.8, "CVSS-BTE", False),
            ("/E:P/CR:L" + _V4_SUPPLEMENTAL, 8.8, "CVSS-BTE", True),
            (_V4_SUPPLEMENTAL, 9.3, "CVSS-B", True),
        ],
    )
    def test_v4_labels_supplemental_and_scores(self, suffix, score, label, supplemental):
        parsed = parse_severity_entry(
            {"type": "CVSS_V4", "score": _V4_BASE + suffix}, 0
        )
        assert parsed.status == "accepted"
        assert parsed.score == score
        assert parsed.label == label
        assert parsed.has_supplemental is supplemental
        assert parsed.metric_version == "4.0"

    def test_v4_no_impact_shortcut(self):
        vector = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
            "VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        )
        parsed = parse_severity_entry({"type": "CVSS_V4", "score": vector}, 0)
        assert parsed.status == "accepted"
        assert parsed.score == 0.0
        assert parsed.score_components["shortcut"] == "no_impact"

    def test_v4_strict_order_and_validation(self):
        vectors = [
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            _V4_BASE + "/CR:L/E:P",
            _V4_BASE + "/E:P/E:U",
            _V4_BASE + "/CR:Z",
            _V4_BASE[: -len("/SA:N")],
            _V4_BASE + "/U:Orange",
        ]
        for vector in vectors:
            parsed = parse_severity_entry({"type": "CVSS_V4", "score": vector}, 0)
            assert parsed.status == "rejected_invalid"
            assert parsed.reason == "invalid_vector"

    def test_cl2_max_selection_tie_and_diagnostics(self):
        raw_entry = {"type": "CVSS_V4", "score": _V4_BASE, "custom": {"k": [1, 2]}}
        entries = [
            {"type": "CVSS_V2", "score": 10.0},
            {"type": "CVSS_V3", "base_score": 7.5},
            {"type": "CVSS_V3", "base_score": 9.1},
            raw_entry,
            {"type": "CVSS_V3", "base_score": 9.3},
        ]
        diagnostic = parse_vulnerability_severity(entries)
        assert diagnostic.status == "accepted"
        assert diagnostic.selected_index == 3
        assert diagnostic.method == "max_valid_score"
        assert diagnostic.score == 9.3
        assert select_max_valid_severity(diagnostic) == 9.3
        assert diagnostic.counts == {
            "accepted": 4,
            "excluded_unsupported_type": 1,
            "rejected_invalid": 0,
            "rejected_conflict": 0,
        }
        assert diagnostic.reason_counts == {
            "none": 4,
            "unsupported_type": 1,
        }
        assert list(diagnostic.reason_counts) == sorted(diagnostic.reason_counts)
        assert diagnostic.entries[3].raw == raw_entry
        assert diagnostic.entries[3].numeric_fields == {}

        serialized = diagnostic.to_dict()
        assert list(serialized) == [
            "status",
            "selected_index",
            "method",
            "score",
            "counts",
            "reason_counts",
            "entries",
        ]
        assert list(serialized["entries"][3]) == [
            "index",
            "status",
            "reason",
            "score",
            "declared_type",
            "metric_version",
            "label",
            "source",
            "vector",
            "numeric_fields",
            "has_supplemental",
            "score_components",
            "raw",
        ]
        assert serialized["counts"] == {
            status: diagnostic.counts.get(status, 0) for status in SEVERITY_ENTRY_STATUSES
        }
        assert json.loads(json.dumps(serialized)) == serialized

    def test_diagnostic_entry_order_and_canonical_numeric_keys(self):
        entry = {
            "type": "CVSS_V3",
            "score": "9.8",
            "cvssScore": 9.8,
            "baseScore": 9.8,
            "base_score": 9.8,
            "cvss_score": 9.8,
        }
        diagnostic = parse_vulnerability_severity([entry, 42, {"type": "CVSS_V3"}])
        assert [item.index for item in diagnostic.entries] == [0, 1, 2]
        assert [item.reason for item in diagnostic.entries] == [
            "none",
            "missing_or_non_dict_entry",
            "missing_score",
        ]
        assert diagnostic.counts == {
            "accepted": 1,
            "excluded_unsupported_type": 0,
            "rejected_invalid": 2,
            "rejected_conflict": 0,
        }
        assert diagnostic.reason_counts == {
            "missing_or_non_dict_entry": 1,
            "missing_score": 1,
            "none": 1,
        }
        assert list(diagnostic.entries[0].numeric_fields) == [
            "baseScore",
            "base_score",
            "cvssScore",
            "cvss_score",
            "score",
        ]

    def test_provenance_and_embedded_data(self):
        assert CVSS_V4_COMMIT_SHA == "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
        assert CVSS_V4_LICENSE == "BSD-2-Clause"
        assert "FIRST.ORG" in CVSS_V4_ATTRIBUTION
        assert len(CVSS_V4_LOOKUP) == 270
        assert len(CVSS_V4_METRIC_ORDER) == 32
        assert len(CVSS_V4_SUPPLEMENTAL_KEYS) == 6
        assert len(CVSS_V4_ENVIRONMENTAL_KEYS) == 14
        assert CVSS_V4_VERIFIED_FILE_HASHES["cvss_lookup.js"] == (
            "d533fe625d95e15b7b488a4bf93dab5f7df16b7e38b0c8ee01281d7b31a8165e"
        )
        assert set(CVSS_V3_REFERENCE_HASHES) == {"cvsscalc30.js", "cvsscalc31.js"}

    def test_model_to_dict_with_empty_diagnostic(self):
        diagnostic = SeverityParseDiagnostic(
            status="no_valid_severity",
            counts={"rejected_invalid": 1},
            reason_counts={"missing_type": 1},
            entries=[SeverityEntryParse(index=0, status="rejected_invalid", reason="missing_type")],
        )
        payload = diagnostic.to_dict()
        assert payload["score"] is None
        assert payload["selected_index"] is None
        assert payload["reason_counts"] == {"missing_type": 1}
        assert payload["counts"] == {
            "accepted": 0,
            "excluded_unsupported_type": 0,
            "rejected_invalid": 1,
            "rejected_conflict": 0,
        }

    @pytest.mark.parametrize(
        "entries",
        [
            [{"type": "CVSS_V3", "base_score": 7.5}],
            [{"type": "CVSS_V3", "score": _V31_MS_C}],
            [{"type": "CVSS_V4", "score": _V4_BASE}],
            [{"type": "CVSS_V2", "score": 10.0}, {"type": "CVSS_V4", "score": _V4_BASE}],
        ],
    )
    def test_method_is_max_valid_score(self, entries):
        diagnostic = parse_vulnerability_severity(entries)
        assert diagnostic.status == "accepted"
        assert diagnostic.method == "max_valid_score"
        assert diagnostic.to_dict()["method"] == "max_valid_score"

    def test_no_valid_severity_has_no_method(self):
        diagnostic = parse_vulnerability_severity([{"type": "CVSS_V3"}])
        assert diagnostic.status == "no_valid_severity"
        assert diagnostic.method is None

    @pytest.mark.parametrize(
        "entry",
        [
            {"type": "CVSS_V3", "base_score": 7.5, "source": "NVD"},
            {"type": "CVSS_V3", "score": _V31_MS_C, "source": "NVD"},
            {"type": "CVSS_V4", "score": _V4_BASE, "source": "NVD"},
            {"type": "CVSS_V4", "score": "CVSS:4.0/AV:F", "source": "NVD"},
            {"type": "CVSS_V2", "score": 9.8, "source": "NVD"},
        ],
    )
    def test_original_osv_source_string_is_preserved(self, entry):
        parsed = parse_severity_entry(entry, 0)
        assert parsed.source == "NVD"
        assert parsed.raw["source"] == "NVD"
        assert parsed.to_dict()["source"] == "NVD"
        diagnostic = parse_vulnerability_severity([entry])
        assert diagnostic.entries[0].source == "NVD"
        if diagnostic.status == "accepted":
            assert diagnostic.method == "max_valid_score"

    @pytest.mark.parametrize(
        "entry",
        [
            {"type": "CVSS_V3", "base_score": 7.5},
            {"type": "CVSS_V3", "score": _V31_MS_C},
            {"type": "CVSS_V4", "score": _V4_BASE},
            {"type": "CVSS_V3"},
        ],
    )
    def test_missing_source_remains_none(self, entry):
        parsed = parse_severity_entry(entry, 0)
        assert parsed.source is None
        assert "source" not in parsed.raw
        assert parsed.to_dict()["source"] is None

    @pytest.mark.parametrize(
        ("entry", "metric_version"),
        [
            ({"type": "CVSS_V3", "base_score": 7.5}, None),
            ({"type": "CVSS_V3", "score": _V31_MS_U}, "3.1"),
            ({"type": "CVSS_V3", "score": _V30_MS_U}, "3.0"),
            ({"type": "CVSS_V4", "score": _V4_BASE}, "4.0"),
            ({"type": "CVSS_V3", "base_score": 7.5, "cvssScore": 7.6}, None),
            ({"type": "CVSS_V3", "score": "CVSS:3.1/AV:Z", "base_score": 7.5}, "3.1"),
        ],
    )
    def test_numeric_and_vector_parsing_do_not_invent_source(self, entry, metric_version):
        parsed = parse_severity_entry(entry, 0)
        diagnostic = parse_vulnerability_severity([entry])
        assert parsed.source is None
        assert diagnostic.entries[0].source is None
        assert parsed.metric_version == metric_version
        if parsed.status == "accepted":
            assert parsed.score_components
            assert diagnostic.method == "max_valid_score"
        else:
            assert parsed.score is None
