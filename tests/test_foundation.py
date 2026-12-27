from pathlib import Path

from dep_risk import __version__
from dep_risk import constants


def test_package_version():
    assert __version__ == "0.1.0"


def test_approved_phase1_constants_present():
    assert constants.MAL_UPLIFT == 40
    assert constants.CONTEXT_UPLIFT_MAX == 10
    assert constants.CONTEXT_UPLIFT_MAX_DEPTH == 15
    assert constants.SEVERITY_MAX == 10
    assert constants.W_DIRECT == 3.0
    assert constants.W_TRANSITIVE == 1.0
    assert constants.W_DEP_UNKNOWN == 1.5
    assert constants.W_PRODUCTION == 2.0
    assert constants.W_DEVELOPMENT == 0.5
    assert constants.W_OPTIONAL == 0.5
    assert constants.W_ENV_UNKNOWN == 1.0
    assert constants.SEVERITY_UNKNOWN_PLACEHOLDER == 2.0
    assert constants.SUPPORTED_LOCKFILE_VERSIONS == {2, 3}


def test_risk_thresholds():
    assert constants.RISK_THRESHOLDS["critical_min"] == 80.0
    assert constants.RISK_THRESHOLDS["high_min"] == 60.0
    assert constants.RISK_THRESHOLDS["medium_min"] == 35.0
    assert constants.RISK_THRESHOLDS["low_min"] == 1.0
    assert constants.RISK_THRESHOLDS["none"] == 0.0


def test_phase1_design_doc_exists_and_contains_key_decisions():
    doc = Path("docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md")
    assert doc.exists()
    text = doc.read_text(encoding="utf-8")
    required = [
        "Phase 1 research design: **Approved by project owner**",
        "RQ1",
        "RQ2",
        "RQ3",
        "MAL_UPLIFT = 40",
        "CONTEXT_UPLIFT_MAX = 10",
        "Score_A = 100 * (S_sev / 10)",
        "Score_B = min(100, Score_A + U_mal)",
        "Score_C = min(100, Score_B + U_ctx)",
        "is_security_finding",
        "SA1-SA10",
        "confirmed_malicious",
        "not_found_in_snapshot",
        "unknown",
        "package-lock.json` versions 2 and 3",
    ]
    for item in required:
        assert item in text, item
