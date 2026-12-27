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

## Development Status
- Phase 0: completed (problem understanding/proposal)
- Phase 1: approved and documented (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`)
- Phase 2: implemented S0–S5 (S1–S4 validation/parsing/enrichment, C9 severity parsing, S5 findings, A/B/C scoring, SA1–SA10 sensitivity, evaluation and pipeline)
- **S0–S5: completed; 500 tests passed, 1 pre-existing Windows symlink privilege skip**

## Project Structure
- `docs/phase-1/` - approved Phase 1 research design and S5 decision tracker
- `src/dep_risk/` - Python package (S0–S5 implementation; standard library only)
- `tests/` - pytest suite covering S0–S5
- `agentic-starter/` - existing template (untouched)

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
