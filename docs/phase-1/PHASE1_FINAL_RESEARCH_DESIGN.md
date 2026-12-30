# Phase 1 — Final Research Design (Approved)

## Project Title
Software Dependency Security Assessment and Risk Prioritization

## Status
- Phase 1 research design: **Approved by project owner**.
- Phase 2 planning: completed (planning only).
- Implementation: **S0–S5 completed** and published in GitHub commits `90baffd` and `34506ca`; verified test result `525 passed, 1 skipped` (pre-existing Windows symlink privilege limitation in `tests/test_openssf_enrichment.py:1096`).
- Experimental evaluation: **not started**; verification evidence and rater preparation exist in `evaluation/`, but final ground-truth labels and RQ1–RQ3 / SA1–SA10 experimental results are pending.

This document records approved Phase 1 decisions. It does not contain experimental results.

## 1. Project Overview
Individual TY B.Sc. Computer Science Semester 6 research-based mini project.

Domains: Cybersecurity, Software Supply Chain Security, Software Dependency Security, Software Engineering.

The project investigates whether combining vulnerability intelligence, confirmed malicious-package intelligence, and project-specific dependency context improves npm dependency risk prioritization compared with severity-only ranking.

## 2. Approved Scope
**In scope:**
- Ecosystem: npm only.
- Supported lockfiles: `package-lock.json` versions 2 and 3.
- Programming language: Python.
- Include production and development dependencies.
- Use OSV for vulnerability intelligence.
- Use OpenSSF malicious package intelligence for confirmed malicious-package information.
- Treat vulnerability advisories and malicious-package records as separate evidence categories.
- Preserve unknown evidence separately from verified absence / not-found evidence.
- Use dependency context in risk prioritization.
- Use explainable rule-based scoring.
- Compare three approaches: A, B and C.
- Maintain reproducible data snapshots and retrieval timestamps.
- Do not install or execute malicious packages.
- Do not automatically apply dependency updates.

**Out of scope:**
- Other package ecosystems.
- Dynamic malware execution or sandboxing.
- Full call-graph analysis.
- Automatic dependency updates.
- IDE integrations and dashboards (outside the core research engine scope only; a supplementary Track B website provides the professional dark cybersecurity dashboard and must not change this approved methodology).
- Machine-learning model training.

## 3. Approved Research Questions
- **RQ1:** How accurately can public security databases identify vulnerable and compromised npm package versions in a project's dependency files?
- **RQ2:** How much does project-specific dependency context change risk ranking compared with severity-based ranking?
- **RQ3:** Can the proposed system explain why a dependency is high risk and suggest a suitable remediation?

## 4. Approved Scoring Model (Severity-Anchored Bounded Uplift)

### Constants
- `MAL_UPLIFT = 40`
- `CONTEXT_UPLIFT_MAX = 10`
- `CONTEXT_UPLIFT_MAX_DEPTH = 15` (SA4 sensitivity only)
- `SEVERITY_MAX = 10`
- `W_DIRECT = 3.0`
- `W_TRANSITIVE = 1.0`
- `W_DEP_UNKNOWN = 1.5`
- `W_PRODUCTION = 2.0`
- `W_DEVELOPMENT = 0.5`
- `W_OPTIONAL = 0.5`
- `W_ENV_UNKNOWN = 1.0`
- `SEVERITY_UNKNOWN_PLACEHOLDER = 2.0`

The unknown severity placeholder applies only when a vulnerability is verified as affecting the installed version but severity information is missing. Preserve the original unknown severity status.

### Eligibility Rule
```text
has_verified_vulnerability =
  (affected_version_status == "affected") AND (|Vd(F)| > 0)

has_confirmed_malicious =
  (confirmed_malicious == true)

is_security_finding =
  has_verified_vulnerability OR has_confirmed_malicious
```

Context alone must never create a security finding.

### Context Formula
```text
W_ctx_raw = W_directness + W_scope
X_ctx = W_ctx_raw / 5.0
U_ctx = CONTEXT_UPLIFT_MAX * X_ctx
```

### Malicious Uplift
```text
U_mal = 40 if confirmed_malicious == true, otherwise 0
```
Unknown and not-found evidence must remain distinguishable.

### Approach Scores
```text
If is_security_finding == false:
  Score_A = Score_B = Score_C = 0

Otherwise:
  Score_A = 100 * (S_sev / 10)
  Score_B = min(100, Score_A + U_mal)
  Score_C = min(100, Score_B + U_ctx)
```

### SA4 Depth Variant (Sensitivity Only)
```text
U_ctx_depth = CONTEXT_UPLIFT_MAX_DEPTH * (W_directness + W_scope + W_depth) / 6.0
Score_C_depth = min(100, Score_B + U_ctx_depth)
```
Apply only in the SA4 sensitivity experiment.

### Risk Thresholds
- Critical: 80–100
- High: 60–79.99
- Medium: 35–59.99
- Low: 1–34.99
- None: 0

## 5. Ranking and Tie-Breaking (Approved)

**Primary ranking:**
- Rank findings by final approach score in descending order.
- Maintain separate rankings for Approaches A, B and C.
- Use `Score_C_depth` only for the SA4 sensitivity variant.

**Tie-breakers apply only when final scores are equal within the same approach:**
1. Higher confirmed malicious evidence / `U_mal`.
2. Higher `S_sev` / `Score_A`.
3. Higher `U_ctx`.
4. Directness: direct > unknown > transitive.
5. Environment: production > unknown > optional > development.
6. Higher verified vulnerability count.
7. Package name ascending.
8. Package version ascending.
9. Package path ascending.

## 6. Saturation and Evidence Preservation
Apply score cap after component addition:
```text
Score_X = min(100, raw_sum_X)
```

Always preserve:
- `S_sev`
- `U_mal`
- `U_ctx`
- Pre-cap scores
- Capped scores
- Saturation status
- Evidence status
- Explanation of score

A score of 100 must not hide underlying evidence or component differences.

## 7. Evidence and Status Rules (Approved)
- Treat vulnerability advisories and malicious-package records as separate evidence categories.
- Preserve unknown evidence separately from verified absence/not-found evidence.
- OpenSSF statuses are distinct: `confirmed_malicious`, `not_found_in_snapshot`, `unknown`.
- `not_found_in_snapshot` is not proof that a package is safe.
- Only `confirmed_malicious` receives `MAL_UPLIFT = 40`.
- OSV affected-version statuses: `affected`, `not_affected`, `unknown`. Unsupported/ambiguous ranges remain `unknown` (never treated as affected or not affected).
- Unknown severity placeholder applies only when a vulnerability is verified as affecting the installed version but severity information is missing; original unknown severity status is preserved.

## 8. Dependency/Lockfile Rules (Approved)
- Support `package-lock.json` v2 and v3 only.
- `packages` object is source of truth for v2/v3.
- v2 legacy `dependencies` object is advisory only.
- Directness comes from root manifest, not package path depth.
- Dependency depth is separate from directness.
- `devOptional` means development environment and optional dependency.
- Keep each installed dependency instance distinct by package path; do not merge records solely by package name and version.
- Do not treat unresolved local links as ordinary registry dependencies.
- Do not treat uninstalled peer dependencies as installed findings.

## 9. Sensitivity Analysis (Approved SA1-SA10)
Preserve all approved sensitivity experiments SA1–SA10.

Key experiments:
- **SA4:** depth enabled only as a sensitivity variant (`Score_C_depth`, `CONTEXT_UPLIFT_MAX_DEPTH=15`).
- **SA5:** unknown severity placeholder and exclusion handling.
- **SA6:** top-three capped severity aggregation only as a sensitivity variant.
- **SA9:** vary `MAL_UPLIFT` = 25, 30, 40, 50; keep `CONTEXT_UPLIFT_MAX = 10`.
- **SA10:** vary `CONTEXT_UPLIFT_MAX` = 5, 10, 15; keep `MAL_UPLIFT = 40`.

Report ranking stability, Spearman correlation, Kendall tau-b, Top-5/Top-10 overlap, tier changes, Retention@5, HighRetention@5, rank shifts, and saturation counts as specified in the approved design.

## 10. Evaluation Methodology (Approved)
- **RQ1:** Precision, Recall, F1-score, false-positive rate. Unknown cases reported separately; unknown records must not be silently included as negative labels.
- **RQ2:** Compare A, B, C using Spearman correlation, Kendall tau-b, Top-5/Top-10 overlap, Jaccard overlap, rank displacement, risk-tier changes. Use same findings/labels across approaches.
- **RQ3:** Explanation completeness, evidence breakdown, remediation coverage, fixed-version verification, Precision@K against pre-registered manual rubric (if used).

Use consistent samples, labels, and deduplication across the three approaches. Do not fabricate experimental results.

## 11. Reproducibility and Safety
- Maintain reproducible data snapshots and retrieval timestamps.
- Preserve source IDs, aliases, raw evidence, and provenance.
- Distinguish cached responses from fresh API responses.
- No malicious package install/execution.
- No automatic dependency updates.
- Use verified fixed versions for remediation recommendations.

## 12. Implementation Status
S0–S5 implementation is completed and published: input validation, npm dependency parsing, OSV and OpenSSF enrichment, C9 severity parsing, finding construction, A/B/C scoring, SA1–SA10 sensitivity variants, evaluation metric helpers, and the end-to-end pipeline. No experimental evaluation or final ground-truth labeling has been executed.

