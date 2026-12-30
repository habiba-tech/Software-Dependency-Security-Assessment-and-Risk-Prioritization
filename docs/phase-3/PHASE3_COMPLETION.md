# Phase 3 — Core Security Engine Implementation (S0–S5) (Completion Record)

Status: **COMPLETED** (published in commits `90baffd` and `34506ca`; register: `docs/PHASE_COMPLETION_REGISTER.md`)

## 1. Phase Objective
Implement the approved S0–S5 technical workstreams as a standard-library-only Python research engine for npm dependency security assessment, risk prioritization, sensitivity analysis and evaluation metric helpers.

## 2. Approved Scope
- S0–S5 are workstreams within Phase 3, not separate project phases (`README.md:24-25`).
- Governed by `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md` and `docs/phase-1/S5_DECISION_TRACKER.md`.
- npm only, lockfile v2/v3, OSV and OpenSSF intelligence, explainable rule-based A/B/C scoring, SA1–SA10 sensitivity-only variants, reproducible timestamps, no malicious package installation/execution, no automatic remediation, `pyproject.toml:25 dependencies=[]`.

## 3. Work Performed
- **S0 Foundation:** approved constants in `src/dep_risk/constants.py`.
- **S1 Validation:** `src/dep_risk/input_validation.py` — npm project input validation and documented limits.
- **S2 Parsing:** `src/dep_risk/dependency_parser.py` — lockfile v2/v3 `packages` source of truth, directness from root manifest, separate dependency depth, `devOptional` handling, local links and uninstalled peers excluded.
- **S3 OSV:** `src/dep_risk/osv_client.py`, `osv_models.py`, `osv_enrichment.py` — stdlib OSV queries, HTTP `200` enforcement, pagination, caching/staleness, affected-version assessments and warnings.
- **S4 OpenSSF:** `src/dep_risk/openssf_client.py`, `openssf_enrichment.py` — metadata-only malicious-package evidence, archive/size/symlink safety, exact-version confirmation only.
- **S5.1–S5.5:** `severity_parser.py`, `finding_builder.py`, `finding_models.py`, `scoring.py`, `sensitivity.py`, `evaluation.py`, `pipeline.py` — CVSS v3.x/v4.0 severity parsing, fail-closed finding alignment, A/B/C scoring with approved constants and nine tie-breakers, SA1–SA10 sensitivity analysis, evaluation metric helpers and `assess_dependencies` end-to-end pipeline.

## 4. Deliverables and File Paths
- `src/dep_risk/` — 16 Python modules listed above.
- `tests/` — 11 pytest modules (`test_foundation.py`, `test_input_validation.py`, `test_dependency_parser.py`, `test_osv_enrichment.py`, `test_openssf_enrichment.py`, `test_severity_parser.py`, `test_finding_builder.py`, `test_scoring.py`, `test_sensitivity.py`, `test_evaluation.py`, `test_pipeline.py`).
- `pyproject.toml` — stdlib-only package config with `pytest` dev extra.
- `docs/PROJECT_PROGRESS.md:48-54` — workstream completion summary.
- `docs/phase-3/PHASE3_COMPLETION.md` — this completion record.

## 5. Technical and Research Decisions
- A1–A5, C1–C11, U1–U3 and CL-2–CL-5 as recorded in `docs/phase-1/S5_DECISION_TRACKER.md`.
- Approved constants (`MAL_UPLIFT=40`, `CONTEXT_UPLIFT_MAX=10`, `CONTEXT_UPLIFT_MAX_DEPTH=15`, `SEVERITY_UNKNOWN_PLACEHOLDER=2.0`, weights and risk thresholds) in `src/dep_risk/constants.py:6-30`.
- Severity-anchored bounded uplift formulas and post-addition capping in `src/dep_risk/scoring.py:195-257`; nine tie-breakers in `scoring.py:317-330`.
- Fail-closed alignment by `package_path` and identity evidence in `finding_builder.py`; U1/U2/U3 missing-rank handling in `evaluation.py`.
- Phase 4 owner-approved hardenings applied to `evaluation.py:36` (`_ranked_intersection`), `finding_builder.py:170-186` (missing/None top-level identity) and `finding_builder.py:401-406` (`mixed_parsed_and_missing_severity`).

## 6. Tests and Verification Results
- Previously verified full test result: `545 passed, 1 skipped` (baseline `525 passed, 1 skipped` at commit `34506ca` plus `20` regression tests added under Phase 4 hardenings). This is a historical result, not a newly executed test run in this documentation task.
- Skip: `tests/test_openssf_enrichment.py:1096` — Windows symlink privilege limitation (`WinError 1314`).
- No dependencies installed; standard library only.

## 7. Git Commit References
- `90baffd` (2026-12-27, `Complete S0-S5 dependency security assessment implementation`) — initial S0–S5 implementation.
- `6e0932e` (2026-12-27, `Clarify research progress and implementation status`) — status clarification.
- `34506ca` (2026-12-28, `Harden OSV and OpenSSF security processing`) — security processing hardening; current HEAD.
- Phase 4 documentation corrections and three hardenings with `20` regression tests remain in the working tree (uncommitted).

## 8. Known Limitations
- `src/dep_risk/evaluation.py` provides metric helpers only; no experimental evaluation or final ground-truth labeling has been executed (Phases 9–10).
- No Track B website code exists in Phase 3; website design is Phase 5 and implementation requires separate authorization (Phases 6–8).

## 9. Remaining Work
- Formal Phase 4 closure pending owner decision (`docs/phase-4/PHASE4_COMPLETION.md`).
- Experimental dataset adjudication and RQ1–RQ3 / SA1–SA10 execution remain in Phases 9–11.

## 10. Owner Approval Status
- Recorded as COMPLETED in `docs/PROJECT_PROGRESS.md:22` and `README.md:25-27`; published in commits `90baffd` and `34506ca`. The central register reflects this recorded status; no separate Phase 3 written approval artifact is present in the repository.
