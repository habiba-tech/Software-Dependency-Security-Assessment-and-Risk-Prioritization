# Phase 5 — Website Architecture and UI Design (Design Deliverable)

## Status and Scope Boundary
- Phase 5 is an **architecture and UI design** deliverable: requirements, specifications, schemas, contracts, and wireframes only. No frontend/backend application code is implemented in Phase 5. Phase 5 remains `PENDING APPROVAL`.
- Owner decisions: **D-P5-01 — Authentication Architecture: APPROVED — Option B (server-side MongoDB sessions)**; **D-P5-02 — Researcher Assignment Authority and Cache Revocation: APPROVED — Option A, including the approved owner assignment-history visibility clarification**; D-P5-03–D-P5-12 remain **PENDING OWNER APPROVAL** (see §11).
- Approved stack (owner decision):
  - Frontend: **React + TypeScript**, **Tailwind CSS**, **Recharts**.
  - Backend: **Python + FastAPI**.
  - Database: **MongoDB** with **PyMongo**.
  - Communication: **REST API with JSON**.
  - Interface: **professional dark cybersecurity dashboard**.
  - Intended users: **developers and researchers**.
- **Dashboards are outside the core research engine scope** (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md:38-44`). The website is a **supplementary Track B interface** that must reuse the existing `src/dep_risk` S0–S5 engine without changing approved research methodology, formulas, constants, tie-breakers, SA1–SA10, or RQ1–RQ3 definitions (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md`, `docs/phase-1/S5_DECISION_TRACKER.md`).
- Companion design documents: `docs/phase-5/PHASE5_MONGODB_DESIGN.md`, `docs/phase-5/PHASE5_REST_API.md`, `docs/phase-5/PHASE5_UI_WIREFRAMES.md`.

## 1. Functional Requirements
| ID | Requirement |
|---|---|
| FR-1 | Authentication: register, login, logout, password reset flow design, session/token lifecycle. |
| FR-2 | Project management: create/read/update/delete projects with owner isolation, metadata, tags, timestamps. |
| FR-3 | Upload: accept `package.json` + `package-lock.json` (v2/v3) via S1 validation; compute SHA-256; store immutable raw artifacts. |
| FR-4 | Assessment execution: orchestrate S1→S2→S3→S4→`assess_dependencies` (S5) through a single engine adapter; persist the exact serialized `_jsonable` engine output as an immutable artifact and bounded query projections in MongoDB. |
| FR-5 | Findings explorer: filter/search by `package_path`, status, tier, `S_sev`/`U_mal`/`U_ctx`, warnings, `missing_severity_vuln_ids`, raw evidence drawer. |
| FR-6 | A/B/C scores and rankings: separate A/B/C ranked tables, tier distribution, rank-shift and saturation visuals using exact engine outputs. |
| FR-7 | Sensitivity view: SA1–SA10 (15 variant configurations) with C8/CL-4/U1–U3 metrics (`Retention@5`, `HighRetention@5`, `MeanRankShift@5`, `MaxRankShift@5`, Spearman, Kendall tau-b, Jaccard, tier changes, exclusions). |
| FR-8 | Assessment history and two-run comparison per project; previous assessments are immutable. |
| FR-9 | Reports: downloadable exact engine JSON and human-readable report; no fabricated results. |
| FR-10 | Researcher dashboard (read-only): curated summaries of E3/E4 preparation status and future Phase 10 RQ/SA results served from MongoDB; no direct filesystem access to `evaluation/`; verification evidence is never displayed as final ground truth. |
| FR-11 | Audit trail: user actions, uploads, assessments, assignment grants/revocations, report downloads, API errors. |

## 2. Non-Functional Requirements
- **Safety:** never run `npm install`, `npm ci`, `npm audit fix`, package scripts, dynamic malware execution/sandboxing, or automatic remediation; never execute assessed packages (`docs/phase-1/PHASE1_FINAL_RESEARCH_DESIGN.md:35-36`, `:196-202`).
- **Research integrity:** preserve assessment timestamps, source IDs, raw evidence, cache/snapshot metadata, pre-cap/capped scores, saturation, `unknown` vs `not_found_in_snapshot` vs `confirmed_malicious`, and U1–U3 missing-rank rules. Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, `score: float | null`, `unranked_or_excluded`, `overall_*_status`, `severity_status`, `evidence_status`, `missing_severity_vuln_ids`, `severity_placeholder_applied`, `saturation`, `pre_cap_scores`, and `capped_scores`; never convert null into zero or an artificial rank such as `i + 1`.
- **Single source of truth:** all scoring, ranking, tie-breakers, SA variants, RQ helpers come from `src/dep_risk`; no second scoring implementation in the website.
- **Engine isolation:** `src/dep_risk` remains standard-library-only (`pyproject.toml:25 dependencies=[]`); website dependencies belong only to the website layer and require separate install approval.
- **MongoDB BSON safety:** MongoDB imposes a 16 MB BSON document limit; never assume the complete serialized `_jsonable` engine output fits in one document. Enforce a conservative 8 MB BSON document target; store the exact serialized engine result and generated reports as immutable, SHA-256-addressed artifacts outside the web root without modifying, truncating, or reserializing the original engine result. Assessment documents store `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded query projections. Large assessment responses return metadata plus an artifact download link rather than embedding oversized results. Artifact-store technology/location and final report/download size limits are **pending owner decisions**.
- **Performance:** OSV/OpenSSF enrichment can be slow; assessment requests run as asynchronous jobs with status polling; UI remains responsive. Async job runner durability (in-process tasks vs dedicated worker/queue) is **pending owner decision under D-P5-09**.
- **Approved authentication (D-P5-01, Option B):** server-side sessions in MongoDB with opaque tokens stored hashed; `HttpOnly`, `Secure`, `SameSite=Strict` cookies; CSRF protection for all cookie-authenticated state-changing requests; server-side session revocation, rotation and fixation protection; generic authentication and rate-limit error responses. No JWT access tokens, no refresh tokens, no `/auth/refresh`, no bearer tokens in JavaScript storage. Password-reset, password-change and detailed session lifecycle requirements remain **pending under D-P5-05**.
- **Security/privacy:** TLS, encryption at rest, secret management, least-privilege database access, egress allowlist restricted to the OSV API and the pinned OpenSSF `ossf/malicious-packages` codeload snapshot, owner and active-assignment authorization on every protected project, assessment, comparison and artifact request against MongoDB, researcher comparison limited to projects belonging to the same owner with active authorization, no cross-owner existence leaks, shared sensitive response caching prohibited with `Cache-Control: no-store` on authenticated project and artifact responses, fresh authorization on every artifact download, and assignment revocation effective on the next protected request without revoking the researcher's entire login session (approved D-P5-02 Option A). Every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner (approved D-P5-02 assignment-history clarification).
- **Upload safety:** bounded upload memory and processing; reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks and path traversal; no extraction, no npm install/audit/execution and no automatic remediation. Duplicate JSON-key handling follows the documented S1 limitation (`input_validation.py:6-11`); any non-scoring lexical pre-check is **pending under D-P5-11**.
- **Artifact download safety:** verify SHA-256 before download; safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`); bounded streaming; raw artifact paths are never exposed to clients. Artifact-store technology/location and report/download size limits are **pending under D-P5-04**.
- **Audit logging:** append-only with bounded retention and tamper protection (retention policy pending under D-P5-08); redact credentials, tokens and sensitive package contents from all logs.
- **Usability/accessibility:** responsive dark cybersecurity theme, WCAG 2.1 AA contrast, keyboard navigation, chart accessibility and screen-reader-friendly data tables.
- **Testability:** contract-tested REST API, offline engine fixtures, no live malicious package execution.

## 3. System Architecture
```text
Browser (React + TypeScript + Tailwind CSS + Recharts)
        |  HTTPS / REST JSON (APPROVED D-P5-01 Option B: server-side MongoDB
        |  session via HttpOnly, Secure, SameSite=Strict cookie + CSRF token)
        v
FastAPI application (/api/v1)  [proposed design; not implemented]
  |-- Auth, session & RBAC middleware / CSRF protection / request-ID middleware
  |-- Idempotency & active-assignment checks
  |-- Routers: auth, projects, assignments, uploads, assessments,
  |            findings, reports, research, audit
  |-- Pydantic v2 request/response schemas
  |-- Service layer (orchestration, validation, job management)
  |-- Repository layer (PyMongo)
  |-- engine_adapter  --->  src/dep_risk (S0-S5, unchanged)
  |                          input_validation.validate_project_inputs
  |                          dependency_parser.parse_dependencies
  |                          osv_enrichment.enrich_dependencies_with_osv
  |                          openssf_enrichment.enrich_dependencies_with_openssf
  |                          pipeline.assess_dependencies
        |                        |
        v                        v
MongoDB (PyMongo)          Immutable SHA-256-addressed artifact store
  users, sessions,           exact serialized _jsonable engine results,
  projects, uploads,         generated reports, raw package.json /
  project_assignments,       package-lock.json, OSV cache,
  assessments (immutable),   pinned OpenSSF snapshot
  artifacts (metadata),
  idempotency_keys,
  findings, sensitivity_runs,
  research_overview (curated), audit_logs
```
- All MongoDB documents target ≤ 8 MB (16 MB hard BSON limit); full engine results and generated reports live in the artifact store, with MongoDB holding `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded projections.
- Outbound network is restricted to the OSV API and the official OpenSSF `ossf/malicious-packages` codeload snapshot; no npm registry package installation or script execution (egress allowlist; **D-P5-10** pending).
- Long assessments are handled by an async job runner (Phase 7 decision: in-process background tasks vs dedicated worker/queue; durability **pending under D-P5-09**).
- Artifact-store technology/location and final report/download size limits are **pending owner decisions under D-P5-04**.

## 4. Frontend Architecture
- **Tooling:** Vite + React + TypeScript (strict mode) + Tailwind CSS + Recharts + React Router.
- **Layers:**
  - `AppShell`: dark sidebar, topbar, user menu, global notifications.
  - `pages/`: Overview, Projects, Upload & Analyze, Findings, Risk Rankings, Sensitivity, History & Compare, Research, Reports, Settings, Login/Register.
  - `features/`: auth, projects, upload, assessment, findings, rankings, sensitivity, history, research, reports.
  - `components/ui/`: buttons, tables, badges, drawers, cards, modals, skeletons, alert banners.
  - `api/`: typed REST client using the approved server-side session cookie (no token in JavaScript/localStorage), `X-CSRF-Token` on state-changing requests, retries for idempotent GETs, error-envelope parsing.
  - `types/`: TypeScript interfaces mirroring `Finding`, `ScoredFinding`, `ScoreParameters`, `SensitivityVariantResult`, `compare_rankings` output.
  - `theme/`: Tailwind dark design tokens (see `PHASE5_UI_WIREFRAMES.md`).
- **Rules:** no client-side score computation, no hardcoded severity/risk thresholds, no fabricated findings; all values rendered from API responses produced by `src/dep_risk`.

## 5. Backend Architecture
- **Framework:** Python + FastAPI with Uvicorn; Pydantic v2 schemas; OpenAPI 3.1 generated automatically.
- **Modules (planned):**
  - `api/v1/routers/`: `auth.py`, `projects.py`, `assignments.py`, `uploads.py`, `assessments.py`, `findings.py`, `reports.py`, `research.py`, `audit.py`.
  - `schemas/`: request/response models and error envelope.
  - `services/`: auth and session service, project service, assignment service, upload service, assessment orchestration, job manager, report builder, audit service.
  - `repositories/`: PyMongo data access with owner-scoped query filters and active-assignment checks.
  - `engine/engine_adapter.py`: sole bridge to `src/dep_risk`.
  - `core/`: config (env/secret store), logging and redaction, error mapping, security headers, CSRF protection, session rotation/fixation protection, rate limiting, egress allowlist.
- **Job state machine:** `queued → running → completed | failed | partial`; partial results and engine warnings are preserved.
- **Authentication (APPROVED — D-P5-01 Option B; not implemented in Phase 5):**
  - Server-side sessions stored in MongoDB `sessions` with opaque tokens kept hashed (`token_hash`); `HttpOnly`, `Secure`, `SameSite=Strict` cookies; CSRF protection for all cookie-authenticated state-changing requests; server-side session revocation, rotation on login/logout/password change and session fixation protection; generic authentication and rate-limit error responses.
  - No JWT access tokens, no rotating refresh tokens, no `/auth/refresh` endpoint, and no session or bearer tokens in JavaScript/localStorage. Previous Option A (JWT + rotating refresh) is not selected.
  - Password-reset, password-change and detailed session lifecycle (idle/absolute TTL, lockout, breached-password policy, CSRF strategy detail) remain **pending under D-P5-05**; no approval is implied for those details.
- **Authorization (approved D-P5-02 Option A, including the approved assignment-history clarification):** project owners exclusively create, view and revoke researcher assignments; owners can view complete assignment history for their own projects, including active and revoked assignments, and revoked assignment records remain available in the owner's assignment history. Researchers can view only their own active assignments; they cannot view other researchers' assignments or access revoked assignments through their self-view. Assignments provide fixed `read_only` project access, do not expire automatically, and are revoked explicitly. Every protected project, assessment, comparison and artifact request verifies ownership or an active assignment against MongoDB; every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner. Researchers may compare only projects belonging to the same owner for which they have active authorization; no cross-owner existence leaks. Shared sensitive response caching is prohibited and authenticated project and artifact responses use `Cache-Control: no-store`; artifact downloads require fresh authorization on every request. Assignment revocation takes effect on the next protected request but does not terminate the researcher's entire login session. Exact endpoint paths, payloads, response fields, listing filters, UI screens, collection fields and indexes are proposed documentation details and are not separately approved by this policy.
- **Idempotency (proposed):** `Idempotency-Key` on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments` backed by `idempotency_keys`; idempotency TTL and exact orchestration-parameter equality rules are **pending owner decisions under D-P5-03**.
- **Artifact handling (proposed):** the engine adapter performs one canonical serialization boundary — serialize `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, compute SHA-256 over those bytes, write the immutable SHA-256-addressed artifact, and store `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification and bounded projections in MongoDB. The immutable artifact is never reserialized, modified or truncated after that boundary; raw artifact paths are never exposed to clients; SHA-256 is verified before download; downloads use safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`) and bounded streaming. Artifact-store technology/location and report/download size limits are **pending under D-P5-04**.
- **Proposed engine error mapping (web-API behaviour only; not implemented in code):** upstream HTTP/network failures (`OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`) → `502/503` as appropriate; unsafe archive/index/local-snapshot input (`OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`) → sanitized `422/502` as appropriate; `S5_S1_INVALID`–`S5_S4_INVALID` → `400`; verified `FindingAlignmentError` codes → `409`. `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are CL-5 finding warning codes (`finding_builder.py:384`, `:393`), not alignment exceptions; they remain preserved warnings on a completed assessment and are never mapped to `409`. Exact mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation**. Always preserve `unknown` vs `not_found_in_snapshot` vs confirmed security findings; never describe `unknown` as safe or not vulnerable.

## 6. Existing Engine Integration Contract
From verified source:
1. `input_validation.validate_project_inputs(project_path)` (`src/dep_risk/input_validation.py:219`) → S1 `ValidationResult` (v2/v3 enforced by `SUPPORTED_LOCKFILE_VERSIONS = {2,3}` in `src/dep_risk/constants.py:30`; documented duplicate-JSON-key limitation in `input_validation.py:6-11`).
2. `dependency_parser.parse_dependencies(validation_result)` → S2 `DependencyParseResult`.
3. `osv_enrichment.enrich_dependencies_with_osv(parse_result, assessment_timestamp=..., ...)` → S3 `OSVEnrichmentResult`; HTTP `200` enforced in `osv_client.py:266-267`; positive match retained per CL-5 (`osv_enrichment.py:434-466`).
4. `openssf_enrichment.enrich_dependencies_with_openssf(parse_result, snapshot_ref=..., assessment_timestamp=..., ...)` → S4 `OpenSSFMaliciousEnrichmentResult`; HTTP `200` and archive guards in `openssf_client.py:1077-1079`, `:1143-1146`; exact npm version match only (`openssf_enrichment.py:193-211`).
5. `pipeline.assess_dependencies(validation_result, parse_result, osv_result, openssf_result, run_sensitivity=True)` (`pipeline.py:68-172`) consumes S1–S4 results and returns a serializable dict with `validation`, `alignment`, `findings`, `scoring`, `evaluation`, `sensitivity`, `counts`, `limitations`.
- **Critical contract detail:** `assess_dependencies` does **not** call S1–S4 itself; the backend orchestrates them and passes their results. It fails closed on invalid/conflicting input (`_failed_result`, `pipeline.py:41-65`).
- The adapter performs a single canonical serialization boundary: serialize `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, compute SHA-256 over those bytes, and write the immutable SHA-256-addressed artifact (never modifying, truncating, or reserializing it afterward); verify SHA-256 before any download and never expose raw artifact paths to clients. The exact result includes `pre_cap_scores`, `capped_scores`, `saturation`, `evidence_status`, `explanation`, `verified_vulnerability_count`, `warnings`, `missing_severity_vuln_ids`, `unranked_or_excluded`, `RQ1 not_evaluated`, and `RQ3` limitations; MongoDB stores only `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded projections.
- **Canonical projection rule:** the immutable assessment result artifact is the single source of truth for `assessments.projections`, `findings`, and `sensitivity_runs`; derived projections are reproducible from that artifact and must be rebuilt from the same bytes with no scoring, ranking, or severity recalculation. BSON guards (8 MB target / 16 MB hard limit) apply to `sensitivity_runs` and all relevant inserts/updates.
- **Frozen contract:** constants in `constants.py:6-30`, A/B/C formulas in `scoring.py:195-257`, nine tie-breakers in `scoring.py:317-330`, SA1–SA10 in `sensitivity.py:170-326`, metrics in `evaluation.py:96-306` are never reimplemented or overridden by the website.

## 7. Error Handling and Logging
- Structured JSON logs with `request_id`, `assessment_id`, `project_id`, stage code, duration; redact credentials, session/CSRF/password-reset tokens and sensitive raw package contents; never log secrets or raw package contents. Append-only audit logs have bounded retention and tamper protection (**D-P5-08** pending).
- Error envelope: `{"code": "...", "message": "...", "details": {...}, "request_id": "..."}`; engine codes preserved in `details` where safe; generic authentication and rate-limit responses avoid account/resource enumeration and cross-owner existence leaks.
- **Proposed HTTP status policy (web-API behaviour only; not implemented):** `400` S1 invalid (`S5_S1_INVALID`), `401` generic unauthenticated, `403` explicit role/CSRF denial (`CSRF_TOKEN_INVALID`), `404` unknown or out-of-scope resource (no cross-owner existence leak), `409` alignment conflict / `IDEMPOTENCY_CONFLICT`, `413` upload too large, `422` schema/snapshot validation error, `429` generic rate limit, `502/503` upstream OSV/OpenSSF failures, `500` unexpected error with generic message. Mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation under D-P5-06**.
- Verified source identifiers only: OpenSSF `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`; OSV `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`; pipeline `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID`; verified `FindingAlignmentError` codes from `finding_builder.py` (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`); CL-5 finding warning codes from `finding_builder.py` (`S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT`, `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE`), preserved as warnings on positive CL-5 matches rather than alignment exceptions. No invented identifiers.
- `unknown`, `not_found_in_snapshot`, and confirmed security findings remain distinct; `unknown` is never safe or not vulnerable.
- Failed/partial assessments keep their records and error codes; only safe read retries use backoff; repeated `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, or alignment conflicts raise operational alerts.

## 8. Privacy and Data Protection
- Per-owner project isolation with `owner_id` plus active-assignment authorization checks against MongoDB on every protected project, assessment, comparison and artifact request; researcher comparison limited to same-owner projects with active authorization; no cross-owner existence leaks (prevents IDOR); fresh artifact-download authorization on every request.
- TLS in transit; encryption at rest for MongoDB and artifact store/backups; egress allowlist restricted to OSV and the pinned OpenSSF codeload snapshot (**D-P5-10** pending).
- Credentials via environment/secret manager, least-privilege MongoDB user, never committed; administrative break-glass access is **pending under D-P5-10**.
- Minimal retention with user export/delete while preserving immutable research-snapshot integrity; user deletion/export versus immutable artifact, audit and research retention is **pending under D-P5-04/D-P5-08**.
- Append-only audit logs for auth events, uploads, assessments, assignment grants/revocations and report downloads, with bounded retention, tamper protection (**D-P5-08** pending) and redaction of credentials, tokens and sensitive package contents; `ip_hash` salting is **pending under D-P5-10**.
- Uploaded lockfiles and findings are not shared across users without consent; researcher views are de-identified by default and show curated read-only summaries stored in MongoDB with explicit provenance labels and freshness timestamps, with no direct `evaluation/` filesystem access and no verification evidence shown as final truth.
- Researcher assignment revocation takes effect on the next protected request without revoking the researcher's entire login session (approved D-P5-02 Option A); shared sensitive response caching is prohibited; authenticated project and artifact responses use `Cache-Control: no-store`; no sensitive cross-user cached responses.

## 9. Testing Strategy (defined in Phase 5; executed in Phase 8)
- **Unit:** Pydantic schemas, engine adapter status/error mapping, repository query filters, auth helpers.
- **Integration:** FastAPI `TestClient` with offline cached engine fixtures; OSV/OpenSSF mocked; no malicious packages and no live npm installs.
- **Contract:** OpenAPI schema validation and typed frontend/backend type parity.
- **Security:** upload fuzzing, path traversal, IDOR/authorization, active-assignment and revocation checks, idempotency replay/conflict, rate limits, secret-leak log checks, dependency confinement.
- **Data integrity:** BSON size guard (8 MB target / 16 MB limit) on `assessments`, `sensitivity_runs` and all relevant inserts/updates, canonical artifact SHA-256 integrity and exact-byte preservation (verified before download), canonical projection consistency/rebuildability, nullable rank/severity/score preservation (`null` never `0` or `i + 1`), `unranked_or_excluded` and evidence-status preservation, no client-side scoring.
- **UI (Phase 8 testing scope):** component tests, accessibility checks (WCAG 2.1 AA), responsive layout checks (1440px desktop, 1024px tablet, 375px mobile), mock-data labeling checks.
- **End-to-end:** offline upload → assessment → findings → A/B/C rankings → sensitivity → streamed report download.
- **Regression:** historically verified baseline `545 passed, 1 skipped` (previously reconfirmed on 2026-12-30 at commit `47b0ac6`; skip `tests/test_openssf_enrichment.py:1096` is the Windows symlink-privilege limitation `WinError 1314`); tests were **not** rerun during this documentation-only task and must remain untouched and green.

## 10. Phase 6 Frontend Implementation Roadmap (proposed; separate approval required)
| Step | Scope |
|---|---|
| 6.1 | Scaffold `website/frontend` (Vite + React + TypeScript strict + Tailwind + Recharts), dark design tokens, lint/test config. |
| 6.2 | Auth shell, routing, protected routes, login/register views. |
| 6.3 | Projects list/create/edit and upload UI with client-side file checks and progress states. |
| 6.4 | Overview dashboard, findings explorer, A/B/C rankings, Recharts charts, evidence/warning drawer. |
| 6.5 | Sensitivity SA1–SA10 view, assessment history, two-run comparison, reports download. |
| 6.6 | Researcher read-only preparation view. |
| 6.7 | Accessibility, responsive polish, i18n-ready copy, error/empty states. |
| 6.8 | Frontend unit/component/a11y tests and API-contract handoff for Phase 7. |

Phase 6 does **not** modify `src/dep_risk`, `tests`, `evaluation`, or approved research methodology, and does not start Phase 7 automatically.

## 11. Phase 5 Owner Decision Register
Decision descriptions are preserved from the initial read-only architecture review; the approval statuses of D-P5-01 and D-P5-02 are updated to reflect explicit owner approval, including the approved D-P5-02 assignment-history clarification. D-P5-03–D-P5-12 remain **PENDING OWNER APPROVAL**; technical recommendations in the Phase 5 docs do not constitute approval.

| Decision | Description | Status |
|---|---|---|
| D-P5-01 | Authentication architecture | **APPROVED — Option B (server-side MongoDB sessions)** |
| D-P5-02 | Researcher assignment authority & cache revocation (including owner assignment-history visibility clarification) | **APPROVED — Option A (owner-only fixed read-only assignments, explicit revocation, owner active/revoked assignment history, researcher active-only self-view, no shared sensitive response caching)** |
| D-P5-03 | Idempotency TTL & equality | PENDING OWNER APPROVAL |
| D-P5-04 | Artifact store, size limits, retention | PENDING OWNER APPROVAL |
| D-P5-05 | Password reset, password change, session lifecycle | PENDING OWNER APPROVAL |
| D-P5-06 | Error mapping for 3 OpenSSF codes | PENDING OWNER APPROVAL |
| D-P5-07 | Rate limits & account lockout | PENDING OWNER APPROVAL |
| D-P5-08 | Audit-log retention & visibility | PENDING OWNER APPROVAL |
| D-P5-09 | Async job runner | PENDING OWNER APPROVAL |
| D-P5-10 | Deployment boundaries | PENDING OWNER APPROVAL |
| D-P5-11 | Upload duplicate-JSON-key policy | PENDING OWNER APPROVAL |
| D-P5-12 | Documentation drift & contract completion | PENDING OWNER APPROVAL |

### D-P5-02 Approved Decision (Option A — exact owner-approved wording)

> Project owners exclusively create, view and revoke researcher assignments. Assignments provide fixed read-only project access and do not expire automatically; revocation is explicit. Every protected project, assessment, comparison and artifact request must verify ownership or an active assignment against MongoDB. Researchers may compare only projects belonging to the same owner for which they have active authorization. Shared sensitive response caching is prohibited; authenticated project and artifact responses use Cache-Control: no-store. Artifact downloads require fresh authorization on every request. Assignment revocation takes effect on the next protected request but does not revoke the researcher's entire login session. Owners can list assignments for their projects, and researchers can view their own active assignments.

### D-P5-02 Approved Clarification — Owner Assignment History Visibility (Option A — exact owner-approved wording)

> Project owners can view the complete assignment history for their own projects, including active and revoked researcher assignments.

Approved clarification policy:
- Owners can list active and revoked assignments for projects they own.
- Owners can create new researcher assignments and revoke active assignments.
- Revoked assignments remain available in the owner's assignment history.
- Researchers can view only their own active assignments; they cannot view other researchers' assignments or access revoked assignments through their self-view.
- Revocation takes effect on the next protected request but does not terminate the researcher's entire login session.
- Every assignment-history request must verify project ownership against MongoDB and must not expose information belonging to another project owner.

This clarification does not change the previously approved D-P5-02 authorization policy. Exact endpoint paths, payloads, response fields, listing filters, UI screens, collection fields, indexes and queries remain proposed implementation details and are not separately approved.
