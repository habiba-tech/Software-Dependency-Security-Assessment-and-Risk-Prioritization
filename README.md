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

Out of scope: other ecosystems, dynamic malware execution/sandboxing, full call-graph reachability, automatic updates, IDE integrations/dashboards, ML training.

## Project Development Status
- **Phase 0 — Problem understanding/proposal:** recorded as completed in this project's README; no standalone proposal artifact is present in this repository.
- **Phase 1 — Final Research Design (Approved):** completed (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`); defines scope, RQ1–RQ3, Approaches A/B/C, SA1–SA10, and evaluation methodology.
- **Phase 2 — Implementation planning:** completed as planning only (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md:8`). The technical implementation workstreams S0–S5 described below are complete.
- **Phases 3–11:** the original Phase 3–11 roadmap is unavailable in this repository. Their exact names, planned activities, and statuses cannot currently be verified and are not invented here.

## Implementation Workstreams (S0–S5)
S0–S5 are completed technical implementation stages, **not research phase numbers**. They implement input validation, npm dependency parsing, OSV and OpenSSF enrichment, C9 severity parsing, finding construction, A/B/C scoring, SA1–SA10 sensitivity variants, evaluation metric helpers, and the end-to-end pipeline.
- Published in GitHub commit `90baffd` (`Complete S0-S5 dependency security assessment implementation`).
- Verified test result: `500 passed, 1 skipped` (pre-existing Windows symlink privilege limitation in `tests/test_openssf_enrichment.py:1093`).
- `src/dep_risk/evaluation.py` provides metric helpers only; no experimental evaluation has been executed.

## Research Work Remaining
Empirical evaluation has **not started**. The following activities and artifacts remain:
- Preparation of a labeled, multi-project evaluation dataset (none is present in this repository).
- Actual pipeline execution on real npm projects with reproducible intelligence snapshots.
- Ground-truth labeling and baseline comparisons across Approaches A, B and C.
- RQ1–RQ3 experimental evaluation.
- SA1–SA10 experimental results.
- Graphs, statistical analysis, discussion and limitations.
- IEEE research paper and final report.

## Project Structure
- `docs/phase-1/` - approved Phase 1 research design and S5 decision tracker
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
