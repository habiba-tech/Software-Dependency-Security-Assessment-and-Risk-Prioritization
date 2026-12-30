# Project Progress

## Project Overview
- Title: **Software Dependency Security Assessment and Risk Prioritization**
- Academic level: TY B.Sc. Computer Science, Semester 6 — individual research mini project.
- Goal: a working, explainable, research-backed npm dependency security assessment platform with a professional cybersecurity dashboard, reproducible evaluation, and IEEE-style documentation.
- Two development tracks:
  - **Track A — Research Engine:** dependency input, analysis, OSV evidence, version verification, OpenSSF evidence, findings, risk scoring, prioritization, experimental evaluation.
  - **Track B — Website (supplementary):** user interface, project management, file uploads, API, assessment execution, results visualization, report generation. Dashboards are outside the core research engine scope; the website must call the existing engine rather than duplicate its scoring logic or change the approved methodology.
- Source of truth for research decisions: `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md` and `docs/phase-1/S5_DECISION_TRACKER.md`.

## Status Legend
`NOT STARTED`, `PLANNING`, `IN PROGRESS`, `BLOCKED`, `PENDING APPROVAL`, `CONDITIONALLY READY`, `COMPLETED`.

Central status authority: `docs/PHASE_COMPLETION_REGISTER.md`; individual records in `docs/phase-0/`–`docs/phase-4/`; reusable template in `docs/PHASE_COMPLETION_TEMPLATE.md`. A phase is marked `COMPLETED` only after explicit owner approval.

## Phase 0–11 Roadmap

| Phase | Name | Status | Notes |
|---|---|---|---|
| Phase 0 | Project Foundation | COMPLETED | Recorded in `README.md:19`; no standalone proposal artifact in this repository; `docs/phase-0/PHASE0_COMPLETION.md`. |
| Phase 1 | Research Design and Methodology | COMPLETED | Approved design at `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`; decisions at `docs/phase-1/S5_DECISION_TRACKER.md`; `docs/phase-1/PHASE1_COMPLETION.md`. |
| Phase 2 | Research Planning | COMPLETED | Planning and technical decisions completed (planning only); `docs/phase-2/PHASE2_COMPLETION.md`. |
| Phase 3 | Core Security Engine Implementation (S0–S5) | COMPLETED | S0–S5 implemented and published in commits `90baffd` and `34506ca`; previously verified test suite `545 passed, 1 skipped` (baseline `525 passed, 1 skipped` plus `20` regression tests); `docs/phase-3/PHASE3_COMPLETION.md`. |
| Phase 4 | Security Engine Audit and Integration | CONDITIONALLY READY | Read-only audit and owner-approved documentation/code-hardening corrections verified; formal Phase 4 closure awaits explicit owner decision (`docs/phase-4/PHASE4_COMPLETION.md`). **Not closed.** |
| Phase 5 | Website Architecture and UI Design | PENDING APPROVAL | Architecture and UI design deliverables updated in `docs/phase-5/`; awaiting owner review. Professional dark cybersecurity dashboard: React + TypeScript + Tailwind CSS + Recharts; authentication Option A vs Option B remains a pending final owner decision; no website implementation started. |
| Phase 6 | Frontend Development | NOT STARTED | Login, dashboard, projects, upload, analysis, charts, history, reports, settings. |
| Phase 7 | Website Backend and Security Engine Integration | NOT STARTED | Python + FastAPI with MongoDB via PyMongo; must call the existing research engine. |
| Phase 8 | Website Testing and Refinement | NOT STARTED | Frontend, backend, integration, upload validation, security and responsive UI testing. |
| Phase 9 | Evaluation Dataset and Ground Truth | IN PROGRESS | E3 dataset collection and E4 ground-truth preparation are completed preparatory work (untracked `evaluation/`); final ground-truth labelling/adjudication and empirical evaluation remain incomplete. |
| Phase 10 | Research Questions and Experiments | NOT STARTED | RQ1–RQ3 and SA1–SA10 experiments not executed. |
| Phase 11 | Results, IEEE Paper and Final Documentation | NOT STARTED | Results, charts, analysis, IEEE-style paper, technical/user docs pending. |

## Current Repository Information
- Root: `C:\Users\User\OneDrive\Documents\habiba\dependency-security-github`
- Branch: `main...origin/main`
- HEAD: `34506cac299a98e319160f3ed606719c4087fa49` (`Harden OSV and OpenSSF security processing`)
- Commit history: `34506ca`, `6e0932e`, `90baffd`, `8f12781`
- Tracked files: `32` before the authorized Phase 4 documentation pass.
- Untracked files: `67` under `evaluation/` (saved on disk but not recorded by Git); none were modified or deleted.
- After the authorized Phase 4 documentation pass and owner-approved corrections: `9` tracked files updated (`README.md`, `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`, `docs/phase-1/S5_DECISION_TRACKER.md`, `src/dep_risk/__init__.py`, `src/dep_risk/finding_models.py`, `src/dep_risk/evaluation.py`, `src/dep_risk/finding_builder.py`, `tests/test_evaluation.py`, `tests/test_finding_builder.py`) plus untracked `docs/PROJECT_PROGRESS.md`, `docs/phase-5/`, and the new phase documentation system (`docs/PHASE_COMPLETION_REGISTER.md`, `docs/PHASE_COMPLETION_TEMPLATE.md`, `docs/phase-0/`, `docs/phase-1/PHASE1_COMPLETION.md`, `docs/phase-2/`, `docs/phase-3/`, `docs/phase-4/`). No commit, push, pull, checkout, or other Git operation performed.
- Safety: standard library only (`pyproject.toml:25 dependencies=[]`); no malicious package installation or execution; no automatic dependency updates.

## Verified Test Results (Historical)
- Previously executed command: `PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -p no:cacheprovider -o addopts= -q -rs` (Git status unchanged before/after; no dependencies installed).
- Previously verified result: `545 passed, 1 skipped` (baseline `525 passed, 1 skipped` plus `20` new regression tests). Not newly executed in the documentation-only phase system pass.
- Skip: `tests/test_openssf_enrichment.py:1096` — `symlink creation requires elevated privileges: [WinError 1314]` (pre-existing Windows symlink privilege limitation).
- No dependencies installed; regression tests added only in `tests/test_evaluation.py` and `tests/test_finding_builder.py`.

## Completed Work
- **S0 Foundation:** approved constants (`MAL_UPLIFT=40`, `CONTEXT_UPLIFT_MAX=10`, `CONTEXT_UPLIFT_MAX_DEPTH=15`, `SEVERITY_UNKNOWN_PLACEHOLDER=2.0`, lockfile versions `{2,3}`).
- **S1 Validation:** `src/dep_risk/input_validation.py` — npm project input validation; documented limits for duplicate JSON keys and unsupported lockfile detection.
- **S2 Parsing:** `src/dep_risk/dependency_parser.py` — lockfile v2/v3 `packages` source of truth, directness from root manifest, separate dependency depth, `devOptional` handling, local links and uninstalled peers excluded.
- **S3 OSV:** `src/dep_risk/osv_client.py`, `osv_models.py`, `osv_enrichment.py` — stdlib OSV queries, HTTP `200` enforcement, pagination, caching/staleness, affected-version assessments and warnings.
- **S4 OpenSSF:** `src/dep_risk/openssf_client.py`, `openssf_enrichment.py` — metadata-only malicious-package evidence, archive/size/symlink safety, exact-version confirmation only.
- **S5.1–S5.5:** stdlib CVSS v3.x/v4.0 severity parsing, fail-closed finding alignment, A/B/C scoring with approved constants and nine tie-breakers, SA1–SA10 sensitivity analysis, evaluation metric helpers, and end-to-end `assess_dependencies` pipeline.
- **Phase 4 documentation pass:** stale status text corrected in `README.md`, `PHASE1_FINAL_RESEARCH_DESIGN.md`, `S5_DECISION_TRACKER.md`, `__init__.py`, and `finding_models.py`; this progress tracker created.
- **Owner-approved Phase 4 corrections:** citations synchronized in `S5_DECISION_TRACKER.md`; Phase 5 warning-code classification corrected in `PHASE5_WEBSITE_ARCHITECTURE.md` and `PHASE5_REST_API.md`; progress status wording aligned with pending approvals; three code hardenings and regression tests applied (`evaluation.py:36`, `finding_builder.py:170-186`, `finding_builder.py:401-406`).

## Evaluation Preparation Status (Untracked `evaluation/`)
- E3 dataset: `41` candidate npm projects (`P001`–`P041`), `21 accepted`, `20 excluded`; `10,006` dependency entries, `9,990` extractable versions, `75` collection log rows, `20` exclusion log rows; `manifest.csv=7512f0103de0`, `collection_log.csv=bc2067dcc712`, `exclusion_log.csv=1ddfbd4af936`.
- E4 inventory: `10,006` occurrences, `9,980 resolved`, `26 unresolved`, `5,308` unique `(npm, package_name, package_version)` units, `2,946` distinct names, `0` aggregate mismatches.
- E4 evidence candidates: `415` NVD CPE rows (`evidence_candidates.csv=d5bcf783a48f`), `106` unique units, `159` CVEs; blinded rater sheets `rater_1.csv` and `rater_2.csv` byte-identical (`3f074d688e31`) with `136` rows and blank truth/justification fields; `sample_design.json=c6ea068bb084`, `REVIEWER_INSTRUCTIONS.md=7b5edb366f0d`.
- E4 vulnerability verification: `415` records, `106` units, `513` sources (`verification_records.csv=a839dd9fbdaa`, `unit_verification_summary.csv=f03f32b4d7a6`, `verification_sources.csv=0b8577b5210c`, `verification_report.md=486aa7c0f154`); statuses `82 verified_supported`, `2 verified_not_applicable`, `27 insufficient_evidence`, `304 source_overlap_only`, `0 pending`.
- E4 maliciousness verification: `118` units, `26` sources (`maliciousness_candidates.csv=caa00f7e3346`, `maliciousness_sources.csv=7312c3494956`, `maliciousness_unit_summary.csv=10a33b2b9045`, `maliciousness_verification_report.md=8a95b75a7367`); `0` exact malicious matches, `118 verified_not_applicable`, `7` documented incidents.
- E4 negative evidence verification: `17` units, `21` records, `20` HTTP-200 sources (`negative_sample.csv=beb89457070a`, `negative_evidence_records.csv=4a1a1762f344`, `negative_sources.csv=721053a0356a`, `negative_unit_summary.csv=7ccc1e84faf7`, `negative_verification_report.md=99434255d7ca`); evidence only, not final truth labels.
- **Not yet done:** final ground-truth truth labels, reviewer distribution/adjudication, pipeline execution on the dataset, RQ1–RQ3 experiments, SA1–SA10 experimental results, graphs/statistics, IEEE paper.

## Website Development Status (Track B)
- Phase 5 design deliverables: updated in `docs/phase-5/` (`PENDING APPROVAL`); Phase 6–8 implementation: `NOT STARTED`.
- Approved Track B stack: React + TypeScript + Tailwind CSS + Recharts frontend; Python + FastAPI backend; MongoDB with PyMongo; professional dark cybersecurity dashboard. Authentication Option A (JWT + rotating refresh) vs Option B (server-side sessions with `HttpOnly`/`SameSite=Strict` cookie + CSRF) remains a **pending final owner decision** (`docs/phase-5/PHASE5_WEBSITE_ARCHITECTURE.md`, `docs/phase-5/PHASE5_REST_API.md`).
- Dashboards are outside the core research engine scope; this supplementary Track B interface must consume the existing `src/dep_risk` engine, must not create a second scoring implementation, and must not display fabricated security results.

## Remaining Work and Items Requiring Approval
- Phase 4 closure: `PENDING APPROVAL` (current register status `CONDITIONALLY READY`, **not closed**) — read-only audit, documentation corrections, and owner-approved code hardening with regression tests applied; official closure awaits explicit owner decision.
- Phase 5 design deliverables: `docs/phase-5/` prepared for owner review; Phase 5 remains `PENDING APPROVAL` until owner approval; authentication Option A vs Option B remains pending; Phase 5 website implementation has not started.
- Owner-approved code hardening applied with regression tests (no further code change pending owner review): `evaluation.py:36` excludes `rank is None` instead of inventing `i + 1`; `finding_builder.py:170-186` fails closed on missing/explicitly `None` top-level stage identity fields; `finding_builder.py:401-406` reports `mixed_parsed_and_missing_severity` when parsed and placeholder severities are combined.
- Git treatment of the `67` untracked `evaluation/` files (leave untracked or plan a separate commit) requires owner decision; no Git operations without permission.
- Phase 6 frontend implementation requires explicit owner approval.

## Next Recommended Action
1. Owner reviews the new phase documentation system (`docs/PHASE_COMPLETION_REGISTER.md`, `docs/PHASE_COMPLETION_TEMPLATE.md`, `docs/phase-0/`–`docs/phase-4/`) and the synchronized `README.md` / `docs/PROJECT_PROGRESS.md` status corrections.
2. Owner decides on Phase 4 official closure (currently `CONDITIONALLY READY`, not closed) and Git treatment of `evaluation/`.
3. Owner reviews the Phase 5 architecture and UI design deliverables in `docs/phase-5/` and decides authentication Option A vs Option B.
4. Only after explicit approval, begin Phase 6 — Frontend Development (followed by Phase 7 backend with MongoDB + PyMongo).
