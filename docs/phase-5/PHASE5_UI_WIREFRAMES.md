# Phase 5 — Dashboard Navigation and Wireframes

## Status and Scope
- Design artifact only; no React/TypeScript/Tailwind/Recharts implementation in Phase 5. Phase 5 remains `PENDING APPROVAL`.
- Owner decisions: **D-P5-01 — Authentication Architecture: APPROVED — Option B (server-side MongoDB sessions)**; **D-P5-02 — Researcher Assignment Authority and Cache Revocation: APPROVED — Option A, including the approved owner assignment-history visibility clarification**; D-P5-03–D-P5-12 remain **PENDING OWNER APPROVAL** (see `PHASE5_WEBSITE_ARCHITECTURE.md` §11). The UI relies on the approved `HttpOnly`/`Secure`/`SameSite=Strict` session cookie with CSRF tokens on state-changing requests; no JWT, refresh token or session token in JavaScript/localStorage. Under approved D-P5-02 Option A and its clarification, owners exclusively create, view and revoke fixed `read_only` assignments without automatic expiry, owners view complete assignment history including active and revoked assignments for their own projects, revoked assignments remain available in the owner's assignment history, researchers view only their own active assignments and cannot view other researchers' assignments or access revoked assignments through their self-view, every assignment-history request verifies project ownership against MongoDB and must not expose another project owner's information, researcher compare is limited to same-owner active-authorized projects, shared sensitive response caching is prohibited with `Cache-Control: no-store` on authenticated project and artifact responses, artifact downloads require fresh authorization on every request, and revocation takes effect on the next protected request without terminating the researcher's entire login session. Exact assignment screens, listing filters, pagination, interaction details and endpoint paths/payloads are proposed design details and are not separately approved. Password-reset, password-change and detailed session lifecycle UI remain **pending under D-P5-05**.
- Professional **dark cybersecurity dashboard** for developers and researchers (supplementary Track B; outside core research engine scope).
- **All example numbers and rows in the wireframes below are MOCK DATA for layout illustration only; never treat them as real results.** All runtime numbers, ranks, tiers, explanations, evidence statuses, and metrics are rendered verbatim from `src/dep_risk` outputs via bounded API projections; no client-side scoring and no fabricated results.
- Nullable honesty: `rank: null` renders `unranked (U1–U3)`, `s_sev: null` / `severity_aggregate: null` / `score: null` render `— (unknown / not available)`, and `unranked_or_excluded` entries are shown in a separate panel; null is never displayed as `0`, a zero risk score, "safe", or an artificial rank such as `i + 1`.
- Companion docs: `PHASE5_WEBSITE_ARCHITECTURE.md`, `PHASE5_MONGODB_DESIGN.md`, `PHASE5_REST_API.md`.

## 1. Design Tokens (Tailwind Dark Theme)
- Background: `#0B1220` (app), `#111C2E` (surface), `#16243A` (elevated/card), border `#24344D`.
- Text: `#E6EDF7` primary, `#9AAEC9` secondary, `#6E85A3` muted.
- Accent: cyan `#22D3EE`, electric blue `#3B82F6`; warning amber `#F59E0B`; danger `#EF4444`; success `#10B981`.
- Risk tiers: Critical `#EF4444`, High `#F97316`, Medium `#F59E0B`, Low `#38BDF8`, None `#10B981`.
- Typography: sans-serif UI, monospace for `package_path`, hashes, CVE/GHSA IDs, and scores.
- Spacing: 4/8/12/16/24/32 px scale; copy tone technical and neutral (no exploit steps, no remediation automation).

## 2. Navigation Structure
```text
+-- Sidebar (dark, fixed 240px) --------------------------------+
|  DEP RISK  [Track B]                                          |
|  > Overview                                                   |
|  > Projects                                                   |
|  > Upload & Analyze                                           |
|  > Findings                                                   |
|  > Risk Rankings (A/B/C)                                      |
|  > Sensitivity (SA1-SA10)                                     |
|  > History & Compare                                          |
|  > Research (read-only)                                       |
|  > Reports                                                    |
|  > Settings                                                   |
|  [user menu | role badge | logout]                            |
+---------------------------------------------------------------+
```
- **Role-specific navigation and permissions:**
  - `developer` (owner): full navigation; manages own projects, uploads, assessments, assignments (exclusively creates, views and revokes and views complete active/revoked assignment history for owned projects), reports, own sessions and own audit-log view.
  - `researcher`: fixed `read_only` navigation to Overview, assigned Projects, Findings, Risk Rankings, Sensitivity, History & Compare (same-owner active-authorized projects only), Reports, Research (read-only) and own active assignments only; cannot view other researchers' assignments or access revoked assignments through self-view; Upload & Analyze, assignment management, settings mutations and ground-truth/reviewer adjudication UI are hidden/disabled; project visibility ends on the next protected request after explicit revocation without terminating the login session (approved D-P5-02 Option A and assignment-history clarification).
  - `admin`: operational user-management and maintenance views only; no access to other users' raw project data without explicit authorization; administrative break-glass UI is **pending under D-P5-10**.
  - Audit-log view: owner-scoped read of the caller's audit events (visibility/retention pending under D-P5-08).

## 3. Page Wireframes
### Overview — [MOCK DATA]
```text
+-------------------------------------------------------------------+
| Overview [MOCK DATA]                          [Project selector v] |
+-------------------+-------------------+-------------------+-------+
| Assessments       | Findings (C)      | Critical/High     | Engine |
| <mock> 12         | <mock> 148        | <mock> 23 / 61    | S0-S5  |
+-------------------+-------------------+-------------------+-------+
| Risk Tier Distribution (Recharts Bar/Donut) [<mock> chart]        |
| [Critical][High][Medium][Low][None]                               |
+-------------------------------------------------------------------+
| Recent Assessments (table: ID, project, created, status, tier, open)|
+-------------------------------------------------------------------+
| Engine Provenance: assessment_timestamp, snapshot_ref, cache_policy |
+-------------------------------------------------------------------+
```

### Projects — [MOCK DATA]
```text
+-------------------------------------------------------------------+
| Projects [MOCK DATA]                          [+ New Project]     |
| [Search...........] [Tag filter v]                               |
+-------------------------------------------------------------------+
| Name | Description | Tags | Assessments | Updated | Actions       |
| <mock> web-app | ...| prod | <mock> 4    | ...     | Open / Edit    |
+-------------------------------------------------------------------+
```

### Assignments (approved D-P5-02 Option A and assignment-history clarification; proposed screens)
- Owner view: view complete assignment history including active and revoked assignments for an owned project, create new fixed `read_only` assignments and revoke active assignments; revoked assignments remain available in the owner's assignment history; no automatic expiry, revocation is explicit; revocation takes effect on the next protected request without terminating the researcher's login session.
- Researcher self-view: view only own active assignments; cannot view other researchers' assignments or access revoked assignments through self-view; no assignment management controls.
- Approved policy: owner assignment history includes active and revoked assignments for owned projects; researcher self-view includes only the researcher's own active assignments; every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner. Exact screens, listing filters, pagination, interaction details, paths/payloads and response fields remain proposed design details and are not separately approved.

### Upload & Analyze
```text
+-------------------------------------------------------------------+
| Upload & Analyze — <Project>                                      |
| [1. Upload] [2. Validate (S1)] [3. Assess (S1-S5)] [4. Results]   |
| package.json        [Choose file]  SHA-256: ...                   |
| package-lock.json   [Choose file]  SHA-256: ...                   |
| Detected lockfile version: v3   [Start Assessment]                |
| Safety notice: no npm install/audit/remediation; no package exec. |
| Validation issues / S1 warnings (expandable)                      |
| Job status: queued | running | completed | failed | partial       |
+-------------------------------------------------------------------+
```

### Findings
```text
+-------------------------------------------------------------------+
| Findings — Assessment <assessment_id>                             |
| [Approach: A|B|C v] [Tier v] [Search package/CVE] [Pagination]    |
+-------------------------------------------------------------------+
| # | Package | Version | Directness | Env | S_sev | U_mal | U_ctx |
|   | Score_C | Tier | Saturation | Status | Details              |
+-------------------------------------------------------------------+
| Drawer: explanation, evidence_status, pre_cap/capped_scores,      |
| missing_severity_vuln_ids, warnings, raw_dependency_record,       |
| raw_osv_record, raw_openssf_record                                |
+-------------------------------------------------------------------+
```
Exact `ScoredFinding.to_dict()` / `Finding.to_dict()` fields (`scoring.py:104-142`, `finding_models.py:181-211`) drive the table and drawer; `rank: null` renders as `unranked (U1–U3)` and never as `0`, and `S_sev: null` renders as `— (unknown / not available)` and never as `0` or "safe". Display `unranked_or_excluded` (`severity_aggregate: float | null`, `score: float | null`, `status`, `reason`) separately with `overall_*_status`, `severity_status`, `evidence_status`, `missing_severity_vuln_ids`, `severity_placeholder_applied`, `saturation`, `pre_cap_scores`, and `capped_scores` preserved verbatim; upstream `unknown`, `not_found_in_snapshot`, and confirmed findings remain distinct.

### Risk Rankings (A/B/C)
```text
+-------------------------------------------------------------------+
| Risk Rankings — A / B / C                    [Approach tabs]      |
| Tier summary chips (Critical/High/Medium/Low/None, exact counts)  |
| Recharts: A→B→C score step chart / top-10 horizontal bar chart   |
+-------------------------------------------------------------------+
| Ranked table (rank, package_path, Score_A, Score_B, Score_C, tier)|
| Rank shift badges computed from engine outputs only               |
+-------------------------------------------------------------------+
| Unranked / Excluded (U1-U3): null rank, null severity/score labels|
+-------------------------------------------------------------------+
```
Null ranks are never coerced to `0` or `i + 1`; unranked/excluded entries are listed separately, not silently dropped or rendered as zero risk.

### Sensitivity (SA1–SA10)
```text
+-------------------------------------------------------------------+
| Sensitivity — 15 Variant Configurations                           |
| Recharts: grouped bar (Retention@5, HighRetention@5), line chart  |
|           (MeanRankShift@5, MaxRankShift@5), correlation chart    |
|           (Spearman, Kendall tau-b), Jaccard / tier changes       |
+-------------------------------------------------------------------+
| Variant table: SA1..SA8, SA9_MAL_25/30/40/50, SA10_CONTEXT_5/10/15|
| columns: variant_id, analysis, metrics, saturation, exclusions    |
+-------------------------------------------------------------------+
| Footnote: SA4 uses CONTEXT_UPLIFT_MAX_DEPTH=15 only; RQ1          |
| not_evaluated; no ground truth or RQ experiments in Track B.      |
+-------------------------------------------------------------------+
```

### History & Compare
```text
+-------------------------------------------------------------------+
| Assessment History — <Project>                                    |
| [Select A] [Select B] [Compare]                                   |
| Table: id, created, status, engine_version, snapshot_ref, tier    |
| Diff view: rank shifts, tier changes, new/resolved findings,      |
|            retention metrics from compare_rankings               |
+-------------------------------------------------------------------+
```
Researcher comparison is limited to projects belonging to the same owner for which the researcher has active authorization (approved D-P5-02 Option A).

### Research (read-only)
```text
+-------------------------------------------------------------------+
| Research Preparation Overview (READ-ONLY, curated summaries)      |
| E3/E4 preparation counts and status; no final truth labels        |
| Verification evidence shown as evidence only, never as truth      |
| Phase 10 RQ/SA results section: disabled until experiments run    |
+-------------------------------------------------------------------+
```
Curated read-only summaries are served from MongoDB (`research_overview`); no website runtime access to `evaluation/` files or direct `evaluation/` source references.

### Reports and Settings
```text
+-------------------------------------------------------------------+
| Reports: [Download exact engine JSON artifact link]               |
|          [Download readable report (streamed)]                    |
|          Large results: metadata + artifact download link         |
| Settings: profile, password change, active sessions, own audit    |
|           log view, export/delete own data                        |
+-------------------------------------------------------------------+
```
Reports stream from immutable SHA-256-addressed artifacts outside the web root with fresh authorization on every request, `Cache-Control: no-store`, hash-verified downloads, safe attachment/`nosniff` headers and bounded streaming; shared sensitive response caching is prohibited (approved D-P5-02 Option A). Final report/download size limits and artifact-store location are **pending under D-P5-04**, and audit-log visibility/retention is **pending under D-P5-08**. All state-changing forms send the CSRF token; no session token is stored in JavaScript/localStorage. Password-change, active-session list/revoke and audit-view details remain **pending under D-P5-05/D-P5-08**.

### Password Reset (pending design under D-P5-05)
```text
+-------------------------------------------------------------------+
| Request Password Reset                                            |
| [Email] [Submit] -> generic confirmation (no account enumeration) |
| Confirm Password Reset                                            |
| [Token from single-use short-lived link] [New password] [Confirm] |
| -> rotate/revoke sessions and redirect to login                   |
+-------------------------------------------------------------------+
```
Password-reset views are documented as a pending design under **D-P5-05**; they do not approve a final token TTL, lockout policy or breached-password policy.

### Loading, Failure, Retry and Service-Outage States
```text
+-------------------------------------------------------------------+
| Loading: skeleton loaders; async jobs show queued | running       |
| Failure: sanitized generic auth/rate-limit errors; [Retry]         |
| Service outage (OSV/OpenSSF): "unknown / not available" notice;   |
|   never "safe", "not found", or 0 risk; partial/failed preserved   |
| Empty state: explicit, no fabricated findings or ranks            |
+-------------------------------------------------------------------+
```
Distinguish **unknown** (upstream unavailable/not checked), **unavailable / not applicable** (`—`, null severity/score) and **zero** (an actual numeric `0` from the engine); null is never rendered as `0`, zero risk, "safe", or an artificial rank such as `i + 1`.

## 4. Recharts Placement Summary
| Page | Chart | Data source (exact engine output) |
|---|---|---|
| Overview | Tier distribution bar/donut | `scoring.tier_counts` / ranked findings |
| Risk Rankings | A→B→C step / top-N bar | `score_a`, `score_b`, `score_c`, `tier` |
| Sensitivity | Retention@5, HighRetention@5 grouped bar | `sensitivity` variant metrics |
| Sensitivity | Mean/MaxRankShift@5 line/bar | `sensitivity` variant metrics |
| Sensitivity | Spearman/Kendall tau-b, Jaccard | `sensitivity` variant metrics |
| History & Compare | Rank-shift bar | `/api/v1/assessments/compare` |

Chart values above are illustrative `[MOCK DATA]`; runtime charts use verbatim API projections only, with no client-side scoring or ranking.

## 5. Accessibility and Integrity Rules (Phase 8 testing scope)
- WCAG 2.1 AA contrast (including tier colors and muted text on `#0B1220`/`#111C2E`), keyboard navigation, focus rings, ARIA labels on charts/tables, and screen-reader text for color-coded tiers (to be verified in Phase 8).
- **Chart accessibility:** every Recharts visualization is paired with a screen-reader-friendly equivalent data table containing the exact engine values; charts expose accessible titles/labels and keyboard-accessible filters.
- Responsive: 1440px desktop, 1024px tablet, 375px mobile (sidebar collapses) (to be verified in Phase 8).
- Empty, loading, failure, retry and service-outage states are always explicit; upstream outages display an `unknown` preservation notice, never "safe", "not found", or zero risk; unknown, unavailable and zero are clearly distinguished.
- No client-side formula recomputation, no null→`0`/`i + 1` coercion, no fabricated findings, no automated remediation buttons, no ground-truth labeling UI and no reviewer adjudication functionality.

## 6. Owner Decision Status
D-P5-01 is **APPROVED — Option B (server-side MongoDB sessions)**. D-P5-02 is **APPROVED — Option A (owner-only fixed read-only assignments, explicit revocation, owner active/revoked assignment history, researcher active-only self-view, no shared sensitive response caching)**. D-P5-03 through D-P5-12 remain **PENDING OWNER APPROVAL**; see `PHASE5_WEBSITE_ARCHITECTURE.md` §11 for the full decision register and exact approved wording.
