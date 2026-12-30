# Phase 1 — Research Design and Methodology (Completion Record)

Status: **COMPLETED** (design approved by project owner; `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md:7`; register: `docs/PHASE_COMPLETION_REGISTER.md`)

## 1. Phase Objective
Define and obtain owner approval for the final research design, scope, research questions, scoring approaches, sensitivity analyses and evaluation methodology before implementation.

## 2. Approved Scope
- Ecosystem: npm only; `package.json` and `package-lock.json` lockfile v2/v3 (`PHASE1_FINAL_RESEARCH_DESIGN.md:21-36`).
- Python implementation, production and development dependencies, OSV vulnerability intelligence, OpenSSF malicious-package intelligence, separate evidence categories, dependency context, explainable rule-based scoring, Approaches A/B/C, reproducible snapshots/timestamps.
- Out of scope: other ecosystems, dynamic malware execution/sandboxing, full call-graph analysis, automatic dependency updates, ML training, dashboards/IDE integrations within the core research engine (a supplementary Track B website must not change this methodology).
- Safety: no malicious package installation/execution and no automatic dependency updates.

## 3. Work Performed
- Final research design authored with approved constants, scoring formulas, risk thresholds, eligibility, tie-breaker order, CVSS severity rules and RQ1–RQ3 definitions (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`).
- S5 decision tracker maintained as the authority for A1–A5, C1–C11, U1–U3 and CL-2–CL-5, resolving SA1–SA10 details absent from the original design listing (`docs/phase-1/S5_DECISION_TRACKER.md`).
- Status text synchronized with implemented S0–S5 workstreams without altering approved decisions.

## 4. Deliverables and File Paths
- `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md` — approved final research design (12 sections).
- `docs/phase-1/S5_DECISION_TRACKER.md` — approved decision record and citation traceability.
- `docs/phase-1/PHASE1_COMPLETION.md` — this completion record.

## 5. Technical and Research Decisions
- RQ1 (detection accuracy), RQ2 (context impact on ranking) and RQ3 (explainability and remediation suggestion) (`PHASE1_FINAL_RESEARCH_DESIGN.md:46-49`).
- Approved constants: `MAL_UPLIFT=40`, `CONTEXT_UPLIFT_MAX=10`, `CONTEXT_UPLIFT_MAX_DEPTH=15` (SA4 only), `SEVERITY_MAX=10`, `SEVERITY_UNKNOWN_PLACEHOLDER=2.0`, directness and environment weights, risk thresholds (`src/dep_risk/constants.py:6-30`).
- Severity-anchored bounded uplift scoring, post-addition capping at 100, eligibility requiring verified affected vulnerability or confirmed malicious finding, nine tie-breakers, U1/U2/U3 unknown-rank rules and SA1–SA10 sensitivity definitions.
- Owner decision dates recorded in `S5_DECISION_TRACKER.md`: C1–C5 and A1–A5 on/before 2026-12-23, U1–U3 on 2026-12-24, CL-2–CL-5 through 2026-12-26.

## 6. Tests and Verification Results
- Design-approval phase; no source code or test suite was executed for this record.
- Verified by document inspection and final audit citation check: `0` stale `docs/...` placeholders in `S5_DECISION_TRACKER.md`; sampled target lines match design sections 4–9 (including §9 SA4–SA10, tie-breakers and metrics).
- No experimental RQ1–RQ3 or SA1–SA10 results are claimed.

## 7. Git Commit References
- `90baffd` (2026-12-27, `Complete S0-S5 dependency security assessment implementation`) — committed `docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md` and `docs/phase-1/S5_DECISION_TRACKER.md`.
- HEAD at this documentation task: `34506cac299a98e319160f3ed606719c4087fa49`; status/citation synchronization from Phase 4 corrections remains in the working tree (uncommitted).

## 8. Known Limitations
- The original design listed SA1–SA10 without defining SA1, SA2, SA3, SA7 and SA8; their approved definitions are recorded in `docs/phase-1/S5_DECISION_TRACKER.md` (`S5_DECISION_TRACKER.md:19`).
- Experimental evaluation and final ground-truth adjudication remain pending (Phases 9–10).

## 9. Remaining Work
- None for Phase 1 design authority. Approved decisions are implemented under Phase 3 and audited under Phase 4; experiments belong to Phases 9–11.

## 10. Owner Approval Status
- **Approved by project owner** (`PHASE1_FINAL_RESEARCH_DESIGN.md:7`); individual A/C/U/CL decisions recorded with owner approval dates in `S5_DECISION_TRACKER.md`. Marked `COMPLETED` in `docs/PHASE_COMPLETION_REGISTER.md`.
