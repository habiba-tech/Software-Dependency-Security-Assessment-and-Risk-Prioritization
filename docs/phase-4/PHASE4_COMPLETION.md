# Phase 4 — Security Engine Audit and Integration (Conditional Record — Owner Closure Pending)

Status: **CONDITIONALLY READY — NOT CLOSED, NOT COMPLETED** (final read-only audit verdict 2026-12-30; register: `docs/PHASE_COMPLETION_REGISTER.md`)

> This record documents verifiable Phase 4 audit and correction work. It is **not** a completion declaration. Phase 4 remains `CONDITIONALLY READY` pending explicit owner approval and formal closure. Do not treat this file as an approved Phase 4 closure record.

## 1. Phase Objective
Audit the S0–S5 security engine against approved Phase 1/S5 decisions, synchronize documentation, apply owner-approved focused hardenings with regression tests, and verify research methodology and repository integrity for formal owner closure.

## 2. Approved Scope
- Read-only audit followed by owner-authorized documentation corrections (A: `S5_DECISION_TRACKER.md` citations; B: Phase 5 warning-code classification; C: `PROJECT_PROGRESS.md` status consistency) and three focused code hardenings with regression tests.
- Strictly bounded to approved files; no dependency installation, no scoring formula changes, no Git writes, no Phase 5 implementation, no automatic advancement.
- Authority: `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`, `docs/phase-1/S5_DECISION_TRACKER.md`, `docs/PROJECT_PROGRESS.md`.

## 3. Work Performed
- **Documentation Correction A:** synchronized shifted citations in `docs/phase-1/S5_DECISION_TRACKER.md` (design §4–§9; removed `docs/...` placeholders).
- **Documentation Correction B:** classified `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` as CL-5 finding warning codes in `docs/phase-5/PHASE5_WEBSITE_ARCHITECTURE.md` and `docs/phase-5/PHASE5_REST_API.md`, never as `FindingAlignmentError` or HTTP `409`.
- **Documentation Correction C:** aligned `docs/PROJECT_PROGRESS.md` statuses (Phase 4 closure pending, Phase 5 pending with auth Option A/B undecided, Phase 9 preparation vs final adjudication).
- **Code Hardening A:** `src/dep_risk/evaluation.py:36` — `_ranked_intersection()` excludes `rank is None` rather than inventing `i + 1` or zero (U1/U2/U3 preserved; RQ2 definitions unchanged).
- **Code Hardening B:** `src/dep_risk/finding_builder.py:170-186` — fail closed on missing or explicitly `None` top-level stage identity fields while preserving `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT` and `S5_AMBIGUOUS_ALIGNMENT`.
- **Code Hardening C:** `src/dep_risk/finding_builder.py:401-406` — `mixed_parsed_and_missing_severity` status for mixed parsed/placeholder severities; placeholder application, missing vulnerability IDs, SA5 and SA6 unchanged.
- **Final read-only audit:** verified all three hardenings, research integrity, documentation consistency, protected files and safe full test run; reported verdict `CONDITIONALLY READY` due to one stale Phase 4 closure statement in `README.md:22`.
- **Phase documentation task:** corrected `README.md:22` to stop declaring Phase 4 officially closed and synchronized statuses with `docs/PHASE_COMPLETION_REGISTER.md`.

## 4. Deliverables and File Paths
- `docs/phase-4/PHASE4_COMPLETION.md` — this conditional record.
- `docs/PHASE_COMPLETION_REGISTER.md` — central 12-phase register (Phase 4 = `CONDITIONALLY READY`).
- `docs/PHASE_COMPLETION_TEMPLATE.md` — reusable phase completion template and permanent approval rule.
- `docs/phase-0/PHASE0_COMPLETION.md` through `docs/phase-3/PHASE3_COMPLETION.md` — completed-phase records.
- Corrected docs: `README.md`, `docs/PROJECT_PROGRESS.md`, `docs/phase-1/S5_DECISION_TRACKER.md`, `docs/phase-5/PHASE5_WEBSITE_ARCHITECTURE.md`, `docs/phase-5/PHASE5_REST_API.md`.
- Corrected code and tests: `src/dep_risk/evaluation.py`, `src/dep_risk/finding_builder.py`, `tests/test_evaluation.py`, `tests/test_finding_builder.py`.

## 5. Technical and Research Decisions
- No approved scoring formula, constant, weight, cap, threshold, eligibility condition, tie-breaker, SA1–SA10 definition, CVSS rule, OSV/OpenSSF evidence semantic, RQ1–RQ3 definition, unknown-never-safe rule or dependency declaration was changed.
- U2 intersection-only correlations and U3 missing-rank reporting preserved; rank `None` is never coerced to zero, `i + 1` or a sentinel.
- CL-5 detail warnings remain non-fatal warnings on positive matches; 409 remains reserved for verified alignment or idempotency conflicts in the proposed web contract.

## 6. Tests and Verification Results
- Previously verified full test result: `545 passed, 1 skipped` (baseline `525 passed, 1 skipped` plus `20` new regression tests in `tests/test_evaluation.py` and `tests/test_finding_builder.py`). Historical verified result, not newly executed during this documentation-only task.
- Safe audit rerun with `PYTHONDONTWRITEBYTECODE=1` and `-p no:cacheprovider` produced `545 passed, 1 skipped` with identical Git status hash before/after (`ade91957f3f7bf1a`).
- Skip: `tests/test_openssf_enrichment.py:1096` (`WinError 1314`, pre-existing Windows symlink privilege limitation).
- Citation verification: `0` stale `docs/...` placeholders; sampled design targets matched sections 4–9.
- Protected areas verified unchanged: `evaluation/` (`67` untracked files), `pyproject.toml`, constants, scoring, sensitivity, severity parsing, OSV/OpenSSF enrichment, pipeline.

## 7. Git Commit References
- HEAD verified: `34506cac299a98e319160f3ed606719c4087fa49` (`Harden OSV and OpenSSF security processing`, 2026-12-28).
- All Phase 4 audit/correction work and this documentation system exist as **uncommitted working-tree changes**; no commit or push has been performed.

## 8. Known Limitations
- Formal Phase 4 closure has not been granted by the owner; status is `CONDITIONALLY READY`, not `COMPLETED`.
- The final read-only audit identified one documentation conflict (stale `README.md:22` "officially closed" wording), corrected during this documentation task pending owner review.
- Git treatment of the uncommitted working tree and `67` untracked `evaluation/` files requires owner decision.
- No Phase 5 website implementation, Phase 6 or Phase 7 work has begun.

## 9. Remaining Work
- Owner review and explicit approval of the `README.md:22` status correction and the new phase documentation system.
- Explicit owner decision to formally close Phase 4 (only then may the register status change to `COMPLETED` with a verified completion date).
- Owner decision on authentication Option A vs Option B and Phase 5 design approval; separate authorization required before Phase 6.

## 10. Owner Approval Status
- **PENDING.** Owner-approved corrections and hardenings have been applied, but formal Phase 4 closure has **not** been approved. Do not mark Phase 4 `COMPLETED` or record a completion date until explicit owner approval is given.
