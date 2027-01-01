# Software Dependency Security Assessment and Risk Prioritization

Research-based mini project (TY B.Sc. Computer Science, Semester 6).

## Research Purpose
This project investigates whether combining vulnerability intelligence, confirmed malicious-package intelligence, and project-specific dependency context improves npm dependency risk prioritization compared with severity-only ranking.

## Scope (Approved Phase 1)
- Ecosystem: npm only
- Inputs: `package.json` and `package-lock.json` (lockfile v2/v3)
- Intelligence: OSV (vulnerabilities) and OpenSSF Malicious Packages (confirmed malicious)
- Approach: explainable, rule-based scoring (Approaches A/B/C)
- Includes production and development dependencies
- Reproducible snapshots/timestamps; no malicious package install/execution; no automatic dependency updates

Out of scope for the core research engine: other ecosystems, dynamic malware execution/sandboxing, full call-graph reachability, automatic updates, IDE integrations/dashboards, ML training. A supplementary Track B website (React + TypeScript + Tailwind CSS + Recharts, FastAPI, MongoDB with PyMongo, professional dark cybersecurity dashboard) consumes the existing S0–S5 engine without changing the approved research methodology; see `docs/PROJECT_PROGRESS.md` and `docs/phase-5/`.

## Project Development Status
Authoritative central status record: `docs/PHASE_COMPLETION_REGISTER.md` (Phase 0–Phase 11). Individual records are in `docs/phase-0/`–`docs/phase-4/`; the Phase 5 completion report is prepared at `docs/phase-5/PHASE5_COMPLETION.md` pending final owner approval. A phase is marked `COMPLETED` only after explicit owner approval; completion documentation must be prepared, verified and approved before moving to the next phase.

- **Phase 0 — Project Foundation:** COMPLETED (foundation recorded in `README.md`; `docs/phase-0/PHASE0_COMPLETION.md`).
- **Phase 1 — Research Design and Methodology:** COMPLETED — approved design at `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`, decisions at `docs/phase-1/S5_DECISION_TRACKER.md`, record at `docs/phase-1/PHASE1_COMPLETION.md`.
- **Phase 2 — Research Planning:** COMPLETED (planning only; `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md:8`, `docs/phase-2/PHASE2_COMPLETION.md`).
- **Phase 3 — Core Security Engine Implementation (S0–S5):** COMPLETED — published in commits `90baffd` and `34506ca`; `docs/phase-3/PHASE3_COMPLETION.md`.
- **Phase 4 — Security Engine Audit and Integration:** COMPLETED — formally approved by project owner on 2026-12-30 after final audit, documentation corrections and three owner-approved code hardenings with regression tests (`docs/phase-4/PHASE4_COMPLETION.md`).
- **Phase 5 — Website Architecture and UI Design:** PENDING APPROVAL — design-only documents in `docs/phase-5/`; all twelve owner decisions `D-P5-01`–`D-P5-12` documented with exact approved wording in `docs/phase-5/PHASE5_WEBSITE_ARCHITECTURE.md` §11; authentication approved as D-P5-01 Option B (server-side MongoDB sessions); completion report at `docs/phase-5/PHASE5_COMPLETION.md` awaits final owner approval; implementation not started.
- **Phase 6–Phase 8:** NOT STARTED.
- **Phase 9 — Evaluation Dataset and Ground Truth:** IN PROGRESS — E3/E4 preparation evidence exists in committed `evaluation/` (`47b0ac6`); final ground-truth adjudication and empirical evaluation remain incomplete.
- **Phase 10–Phase 11:** NOT STARTED.

## Implementation Workstreams (S0–S5)
S0–S5 are completed technical implementation stages, **not research phase numbers**. They implement input validation, npm dependency parsing, OSV and OpenSSF enrichment, C9 severity parsing, finding construction, A/B/C scoring, SA1–SA10 sensitivity variants, evaluation metric helpers, and the end-to-end pipeline.
- Published in GitHub commits `90baffd` (`Complete S0-S5 dependency security assessment implementation`) and `34506ca` (`Harden OSV and OpenSSF security processing`).
- Historical verified test result (reconfirmed 2026-12-30 on commit `47b0ac6`; not rerun during Phase 5 documentation-only work): `545 passed, 1 skipped` (baseline `525 passed, 1 skipped` plus `20` regression tests from Phase 4 corrections; pre-existing Windows symlink privilege limitation in `tests/test_openssf_enrichment.py:1096`).
- `src/dep_risk/evaluation.py` provides metric helpers only; no experimental evaluation has been executed.

## Evaluation Preparation Status
E3 dataset preparation and E4 ground-truth preparation are committed in `evaluation/` (commit `47b0ac6`):
- `evaluation/dataset/`: 41 candidate npm projects (`P001`–`P041`), 21 accepted with pinned snapshots and collection logs, 20 excluded with documented reasons.
- `evaluation/ground_truth/`: dependency inventory, NVD CPE evidence candidates, blinded rater sheets, and verified vulnerability, maliciousness and negative-evidence records.
- These verification records are evidence only; final ground-truth truth labels have **not** been assigned.

## Research Work Remaining
Empirical evaluation has **not started**. The following activities and artifacts remain:
- Final ground-truth labeling and reviewer adjudication (verification evidence is not a final truth label).
- Actual pipeline execution on the prepared multi-project dataset with reproducible intelligence snapshots.
- Baseline comparisons across Approaches A, B and C.
- RQ1–RQ3 experimental evaluation.
- SA1–SA10 sensitivity experimental results.
- Graphs, statistical analysis, discussion and limitations.
- IEEE research paper and final report.

## Project Structure
- `docs/PHASE_COMPLETION_REGISTER.md` - central status record for Phase 0–Phase 11
- `docs/PHASE_COMPLETION_TEMPLATE.md` - reusable phase completion template and permanent approval rule
- `docs/phase-0/`–`docs/phase-4/` - individual phase records (Phase 0–4 completed; Phase 4 formally approved 2026-12-30)
- `docs/phase-1/` - approved Phase 1 research design and S5 decision tracker
- `docs/phase-5/` - Phase 5 design-only deliverables and completion report (all decisions approved; final completion approval pending)
- `docs/PROJECT_PROGRESS.md` - progress and evidence tracker
- `src/dep_risk/` - Python package (S0–S5 implementation; standard library only)
- `tests/` - pytest suite covering S0–S5

## Setup (minimal)
Requires Python 3.11+.

```bash
python -m pytest
```

Optional (dev dependency):
```bash
python -m pip install -e ".[dev]"
```

## Safety and Research Integrity
- No malicious packages are installed or executed.
- Unknown evidence is preserved separately from not-found/verified-absence evidence.
- Approved Phase 1 scoring/eligibility/ranking/sensitivity decisions are treated as authoritative.
