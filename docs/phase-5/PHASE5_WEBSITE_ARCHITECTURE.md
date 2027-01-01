# Phase 5 — Website Architecture and UI Design (Design Deliverable)

## Status and Scope Boundary
- Phase 5 is an **architecture and UI design** deliverable: requirements, specifications, schemas, contracts, and wireframes only. No frontend/backend application code is implemented in Phase 5. Phase 5 remains `PENDING APPROVAL`.
- Owner decisions: **D-P5-01 through D-P5-12 are APPROVED** (D-P5-01 Option B; D-P5-02 Option A including the approved owner assignment-history visibility clarification; D-P5-05; D-P5-08 Option A; D-P5-10 Option A; D-P5-03, D-P5-04, D-P5-06, D-P5-07, D-P5-09, D-P5-11 and D-P5-12). Exact owner-approved wording is preserved in §11; remaining items labelled "pending technical specification" are implementation details not resolved by these decisions.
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
- **MongoDB BSON safety:** MongoDB imposes a 16 MB BSON document limit; never assume the complete serialized `_jsonable` engine output fits in one document. Enforce a conservative 8 MB BSON document target; store the exact serialized engine result and generated reports as immutable, SHA-256-addressed artifacts outside the web root without modifying, truncating, or reserializing the original engine result. Assessment documents store `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded query projections. Large assessment responses return metadata plus an artifact download link rather than embedding oversized results. Approved under D-P5-04: dedicated local immutable SHA-256-addressed artifact store outside the web root; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, generated report/download ≤ 100 MB; raw artifact paths never exposed, fresh authorization and SHA-256 verification on every download, `Cache-Control: no-store`, safe headers and bounded streaming. Exact backend/location, retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**.
- **Performance:** OSV/OpenSSF enrichment can be slow; assessment requests run as asynchronous jobs with status polling; UI remains responsive. Approved under D-P5-09: dedicated worker polling a MongoDB-backed durable job queue with lease/heartbeat and stale-job recovery; `queued → running → completed | failed | partial`; `assess_dependencies` never runs on the FastAPI event loop. Exact poll interval, lease duration, heartbeat frequency, retry policy and concurrency limits remain **pending technical specification**.
- **Approved authentication (D-P5-01, Option B):** server-side sessions in MongoDB with opaque tokens stored hashed; `HttpOnly`, `Secure`, `SameSite=Strict` cookies; CSRF protection for all cookie-authenticated state-changing requests; server-side session revocation, rotation and fixation protection; generic authentication and rate-limit error responses. No JWT access tokens, no refresh tokens, no `/auth/refresh`, no bearer tokens in JavaScript storage. Password-reset, password-change and session lifecycle requirements are **approved under D-P5-05**; exact token transport, endpoint payloads and implementation details remain subject to technical specification.
- **Security/privacy:** TLS, encryption at rest, secret management, least-privilege database access, egress allowlist restricted to the OSV API and the pinned OpenSSF `ossf/malicious-packages` codeload snapshot, owner and active-assignment authorization on every protected project, assessment, comparison and artifact request against MongoDB, researcher comparison limited to projects belonging to the same owner with active authorization, no cross-owner existence leaks, shared sensitive response caching prohibited with `Cache-Control: no-store` on authenticated project and artifact responses, fresh authorization on every artifact download, and assignment revocation effective on the next protected request without revoking the researcher's entire login session (approved D-P5-02 Option A). Every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner (approved D-P5-02 assignment-history clarification).
- **Upload safety:** bounded upload memory and processing; reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks and path traversal; no extraction, no npm install/audit/execution and no automatic remediation. Approved under D-P5-11: website-only lexical duplicate-JSON-key pre-check before `validate_project_inputs` rejects uploads with API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload hash deduplication and idempotency checks; `src/dep_risk/input_validation.py` and engine contracts are unchanged. The parser carve-out versus the documented S1 limitation (`input_validation.py:6-11`) and exact pre-check implementation remain **pending technical specification**.
- **Artifact download safety:** dedicated local immutable SHA-256-addressed artifact store outside the web root under approved D-P5-04; fresh authorization and SHA-256 verification before download; `Cache-Control: no-store`; safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`); bounded streaming; raw artifact paths are never exposed to clients; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB. Exact backend/location, retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**.
- **Audit logging (approved D-P5-08 Option A):** append-only and hash-chained with a default 365-day retention period, extendable by an authorized owner-approved incident hold; access restricted to owner own projects/account, researcher own permitted events, and administrator metadata-only operational fields; passwords, raw reset tokens, session tokens, CSRF tokens and raw package contents are never written to audit or application logs; ordinary user-facing deletion does not silently rewrite or invalidate historical audit records. Exact schema/field definitions, hash-chain construction/verification, verification frequency/integrity-failure handling, incident-hold procedure, purge mechanism/retention exceptions and administrator metadata visibility boundaries remain subject to separate technical specification.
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
- Outbound network is restricted by default-deny egress allowlisted strictly to the OSV API and the pinned official OpenSSF `ossf/malicious-packages` codeload snapshot; no npm registry package installation, package execution, external breached-password API or other unauthorized outbound service (approved D-P5-10 Option A; exact network, firewall, DNS and deployment configuration remain subject to separate technical specification).
- Long assessments are handled by a dedicated worker polling a MongoDB-backed durable job queue with lease/heartbeat and stale-job recovery (approved D-P5-09); states `queued → running → completed | failed | partial`; `assess_dependencies` never runs on the FastAPI event loop. Exact poll interval, lease duration, heartbeat frequency, retry policy and concurrency limits remain **pending technical specification**.
- Approved D-P5-04: dedicated local immutable SHA-256-addressed artifact store outside the web root; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB; fresh authorization, SHA-256 verification, `Cache-Control: no-store`, safe headers and bounded streaming on every download. Exact backend/location, retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**.

## 4. Frontend Architecture
- **Tooling:** Vite + React + TypeScript (strict mode) + Tailwind CSS + Recharts + React Router.
- **Layers:**
  - `AppShell`: dark sidebar, topbar, user menu, global notifications.
  - `pages/`: Overview, Projects, Upload & Analyze, Findings, Risk Rankings, Sensitivity, History & Compare, Research, Reports, Settings, Login/Register.
  - `features/`: auth, projects, upload, assessment, findings, rankings, sensitivity, history, research, reports.
  - `components/ui/`: buttons, tables, badges, drawers, cards, modals, skeletons, alert banners.
  - `api/`: typed REST client using the approved server-side session cookie (no token in JavaScript/localStorage), session-bound synchronizer CSRF token on state-changing requests (`X-CSRF-Token` transport is proposed; exact transport subject to technical specification under D-P5-05), retries for idempotent GETs, error-envelope parsing.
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
  - Server-side sessions stored in MongoDB `sessions` with opaque tokens kept hashed (`token_hash`); `HttpOnly`, `Secure`, `SameSite=Strict` cookies; CSRF protection for all cookie-authenticated state-changing requests; server-side session revocation, rotation on login/logout and session fixation protection; password change invalidates all active sessions including the current session, requiring fresh authentication (approved D-P5-05); generic authentication and rate-limit error responses.
  - No JWT access tokens, no rotating refresh tokens, no `/auth/refresh` endpoint, and no session or bearer tokens in JavaScript/localStorage. Previous Option A (JWT + rotating refresh) is not selected.
  - **Approved under D-P5-05 (password reset, password change and session lifecycle):** Argon2id password hashing with at least 12 characters and no plaintext storage or logging; no external breached-password checking API and no unauthorized network egress; cryptographically unpredictable single-use reset tokens stored only as secure hashes and expiring after 15 minutes; successful reset invalidates the consumed token and all active sessions; authenticated password change requires valid authentication and CSRF protection and invalidates all active sessions including the current session, requiring fresh authentication; 30-minute idle timeout and 7-day absolute lifetime distinguished in the session data model and enforced server-side on every authenticated request (MongoDB TTL cleanup is background data cleanup only and never an authorization or credential-expiry mechanism under approved D-P5-10 Option A); session-bound synchronizer CSRF token for authenticated state-changing requests and reset-flow-bound CSRF for unauthenticated reset confirmation; expired, consumed or revoked credentials rejected even if TTL cleanup has not occurred. The reset-token delivery channel remains undecided and requires a separate owner decision; any local/offline breached-password mechanism, exact token transport, endpoint payloads and implementation details require separate technical specification. Existing D-P5-01 server-side session architecture is unchanged.
- **Authorization (approved D-P5-02 Option A, including the approved assignment-history clarification):** project owners exclusively create, view and revoke researcher assignments; owners can view complete assignment history for their own projects, including active and revoked assignments, and revoked assignment records remain available in the owner's assignment history. Researchers can view only their own active assignments; they cannot view other researchers' assignments or access revoked assignments through their self-view. Assignments provide fixed `read_only` project access, do not expire automatically, and are revoked explicitly. Every protected project, assessment, comparison and artifact request verifies ownership or an active assignment against MongoDB; every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner. Researchers may compare only projects belonging to the same owner for which they have active authorization; no cross-owner existence leaks. Shared sensitive response caching is prohibited and authenticated project and artifact responses use `Cache-Control: no-store`; artifact downloads require fresh authorization on every request. Assignment revocation takes effect on the next protected request but does not terminate the researcher's entire login session. Exact endpoint paths, payloads, response fields, listing filters, UI screens, collection fields and indexes are proposed documentation details and are not separately approved by this policy.
- **Idempotency (approved D-P5-03):** `Idempotency-Key` on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments` backed by `idempotency_keys`, scoped `(owner_id, route, key)` with configurable default 24h TTL and canonical normalized request hash; upload hash deduplication (approved D-P5-02 Option A) is evaluated first, same normalized hash replays the stored response/resource, differing hash returns `409 IDEMPOTENCY_CONFLICT` without executing the engine. Exact normalization rules, allowlisted orchestration parameters, concurrency/locking and expiration handling remain **pending technical specification**.
- **Artifact handling (proposed):** the engine adapter performs one canonical serialization boundary — serialize `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, compute SHA-256 over those bytes, write the immutable SHA-256-addressed artifact, and store `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification and bounded projections in MongoDB. The immutable artifact is never reserialized, modified or truncated after that boundary; raw artifact paths are never exposed to clients; SHA-256 is verified before download; downloads use safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`) and bounded streaming. Approved D-P5-04 size limits (`package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB) and immutable SHA-256-addressed local storage outside the web root apply; exact backend/location, retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**.
- **Proposed engine error mapping (web-API behaviour only; not implemented in code):** upstream HTTP/network failures (`OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`) → `502/503` as appropriate; unsafe archive/index/local-snapshot input (`OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_INVALID_JSON`) → sanitized `422` as appropriate; approved D-P5-06 mapping for the three OpenSSF upstream/snapshot integrity codes: `OSF_UNSAFE_ARCHIVE_PATH` → `502`, `OSF_UNSAFE_LOCAL_PATH` → `503`, `OSF_FILE_CHANGED_DURING_SCAN` → `503`, never `409`/`400`/`422`, preserving `completed_with_errors`/partial results and emitting repeated sanitized alerts without echoing raw archive members or internal/local paths; `S5_S1_INVALID`–`S5_S4_INVALID` → `400`; verified `FindingAlignmentError` codes → `409`. `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are CL-5 finding warning codes (`finding_builder.py:384`, `:393`), not alignment exceptions; they remain preserved warnings on a completed assessment and are never mapped to `409`. Always preserve `unknown` vs `not_found_in_snapshot` vs confirmed security findings; never describe `unknown` as safe or not vulnerable.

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
- Structured JSON logs with `request_id`, `assessment_id`, `project_id`, stage code, duration; redact credentials, session/CSRF/password-reset tokens and sensitive raw package contents; never log secrets or raw package contents. Append-only, hash-chained audit logs have a default 365-day retention period with owner-approved incident hold and restricted visibility (approved D-P5-08 Option A; exact schema, hash-chain construction/verification, verification frequency, incident-hold procedure, purge mechanism/exceptions and admin metadata boundaries remain subject to separate technical specification).
- Error envelope: `{"code": "...", "message": "...", "details": {...}, "request_id": "..."}`; engine codes preserved in `details` where safe; generic authentication and rate-limit responses avoid account/resource enumeration and cross-owner existence leaks.
- **Proposed HTTP status policy (web-API behaviour only; not implemented):** `400` S1 invalid (`S5_S1_INVALID`), `401` generic unauthenticated, `403` explicit role/CSRF denial (`CSRF_TOKEN_INVALID`), `404` unknown or out-of-scope resource (no cross-owner existence leak), `409` alignment conflict / `IDEMPOTENCY_CONFLICT`, `413` upload too large, `422` schema/snapshot validation error, `429` generic rate limit, `502/503` upstream OSV/OpenSSF failures, `500` unexpected error with generic message. Approved D-P5-06 mapping: `OSF_UNSAFE_ARCHIVE_PATH` → `502`, `OSF_UNSAFE_LOCAL_PATH` → `503`, `OSF_FILE_CHANGED_DURING_SCAN` → `503`, never `409`/`400`/`422`.
- Verified source identifiers only: OpenSSF `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`; OSV `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`; pipeline `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID`; verified `FindingAlignmentError` codes from `finding_builder.py` (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`); CL-5 finding warning codes from `finding_builder.py` (`S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT`, `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE`), preserved as warnings on positive CL-5 matches rather than alignment exceptions. No invented identifiers.
- `unknown`, `not_found_in_snapshot`, and confirmed security findings remain distinct; `unknown` is never safe or not vulnerable.
- Failed/partial assessments keep their records and error codes; only safe read retries use backoff; repeated `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, or alignment conflicts raise operational alerts.

## 8. Privacy and Data Protection
- Per-owner project isolation with `owner_id` plus active-assignment authorization checks against MongoDB on every protected project, assessment, comparison and artifact request; researcher comparison limited to same-owner projects with active authorization; no cross-owner existence leaks (prevents IDOR); fresh artifact-download authorization on every request.
- Hardened single-host/container deployment with TLS in transit, encryption at rest for MongoDB, artifact store and backups, secrets supplied through environment variables or an approved secret manager, and a least-privilege MongoDB user (approved D-P5-10 Option A). Default-deny egress is allowlisted strictly to the OSV API and the pinned official OpenSSF `ossf/malicious-packages` codeload snapshot; no npm registry installation, package execution, external breached-password API or other unauthorized outbound service. Shared sensitive authenticated-response caching remains prohibited under D-P5-02 and authenticated project, assessment, comparison and artifact responses continue to use `Cache-Control: no-store`. Physical hosting provider/infrastructure topology, secret-rotation schedule/procedure, backup topology/frequency/recovery, trusted-proxy configuration/trust chain and exact network/firewall/DNS/deployment configuration remain subject to separate technical specification.
- Credentials are supplied through environment variables or an approved secret manager and never committed; the MongoDB user is least-privilege (approved D-P5-10 Option A). Administrative break-glass access shall not permit assignment grants or access to raw project data; administrative operations remain restricted to metadata-only operational maintenance and do not bypass owner-scoped authorization or expose protected project contents (approved D-P5-10 Option A).
- Minimal retention with user export/delete while preserving immutable research-snapshot integrity and append-only audit integrity (approved D-P5-08 Option A: ordinary user-facing deletion does not silently rewrite or invalidate historical audit records); approved D-P5-04 requires that user-facing deletion of projects/uploads must not rewrite or invalidate immutable research snapshots or append-only audit records; exact artifact retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**, as do exact audit purge mechanism/retention exceptions under D-P5-08.
- Append-only, hash-chained audit logs record authentication and password-reset activity, uploads, assessments, researcher assignment grants/revocations and report downloads, with default 365-day retention extendable by an authorized owner-approved incident hold (approved D-P5-08 Option A). Project owners may view audit events for their own projects and account subject to ownership verification; researchers may view only their own permitted audit events and not another researcher's or project owner's private audit history; administrators may access metadata-only operational audit fields and never raw project data, package contents, passwords, reset tokens, session tokens, CSRF tokens or other credentials. Passwords, raw reset tokens, session tokens, CSRF tokens and raw package contents are never written to audit logs or application logs. The `ip_hash` field uses HMAC-SHA-256 with a rotating secret (approved D-P5-10 Option A). Exact schema/field definitions, hash-chain construction/verification, verification frequency/integrity-failure handling, incident-hold authorization/review/release, purge mechanism/retention exceptions and administrator metadata visibility boundaries remain subject to separate technical specification.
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
Decision descriptions are preserved from the initial read-only architecture review. All Phase 5 decisions D-P5-01 through D-P5-12 are **APPROVED** by the owner; the exact approved wording is preserved in the subsections below. Items explicitly listed as "pending technical specification" or "undecided" in the approved wording are not resolved by these decisions and must not be invented.

| Decision | Description | Status |
|---|---|---|
| D-P5-01 | Authentication architecture | **APPROVED — Option B (server-side MongoDB sessions)** |
| D-P5-02 | Researcher assignment authority & cache revocation (including owner assignment-history visibility clarification) | **APPROVED — Option A (owner-only fixed read-only assignments, explicit revocation, owner active/revoked assignment history, researcher active-only self-view, no shared sensitive response caching)** |
| D-P5-03 | Idempotency TTL & equality | **APPROVED** (configurable default 24h TTL, canonical normalized request hash + explicit orchestration allowlist, upload hash dedup first, `409 IDEMPOTENCY_CONFLICT` on differing payload; exact normalization/concurrency pending technical specification) |
| D-P5-04 | Artifact store, size limits, retention | **APPROVED** (dedicated local immutable SHA-256-addressed artifact store outside web root; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB; exact backend/retention/deletion pending technical specification) |
| D-P5-05 | Password reset, password change, session lifecycle | **APPROVED** (Argon2id ≥12 chars; 15-min single-use hashed reset tokens; all-session invalidation; 30-min idle / 7-day absolute server-side session checks; session-bound and reset-flow-bound CSRF; reset-token delivery channel undecided) |
| D-P5-06 | Error mapping for 3 OpenSSF codes | **APPROVED** (`OSF_UNSAFE_ARCHIVE_PATH` → `502`, `OSF_UNSAFE_LOCAL_PATH` → `503`, `OSF_FILE_CHANGED_DURING_SCAN` → `503`; never `409`/`400`/`422`; raw paths never echoed) |
| D-P5-07 | Rate limits & account lockout | **APPROVED** (MongoDB atomic per-IP/account sliding windows; recommended defaults 10 failed/account and 30/IP per 15 min → fixed 15-min lockout, no permanent lockout, generic `429`; exact thresholds/proxy trust pending technical specification) |
| D-P5-08 | Audit-log retention & visibility | **APPROVED — Option A (append-only, hash-chained, 365-day default retention with owner-approved incident hold; owner/researcher/admin metadata visibility rules; HMAC `ip_hash`; no sensitive credentials or raw contents logged)** |
| D-P5-09 | Async job runner | **APPROVED** (dedicated worker polling MongoDB-backed durable queue with lease/heartbeat/stale recovery; states `queued → running → completed`, `failed`, `partial`; no engine on event loop; poll/lease/retry parameters pending technical specification) |
| D-P5-10 | Deployment boundaries | **APPROVED — Option A (hardened single-host/container; default-deny egress to OSV + pinned OpenSSF codeload only; metadata-only admin maintenance; HMAC-SHA-256 rotating `ip_hash`; TTL cleanup background-only)** |
| D-P5-11 | Upload duplicate-JSON-key policy | **APPROVED** (website-only lexical duplicate-JSON-key pre-check before `validate_project_inputs`; API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload dedup/idempotency; no `src/dep_risk` change; parser carve-out pending technical specification) |
| D-P5-12 | Documentation drift & contract completion | **APPROVED** (documentation consolidation approach; stale reference correction; completion report prepared from `docs/PHASE_COMPLETION_TEMPLATE.md` and remaining `PENDING FINAL OWNER APPROVAL`) |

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

### D-P5-05 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> The application shall use Argon2id for password hashing. Passwords must contain at least 12 characters. Passwords must never be stored or logged in plaintext.
>
> The application shall not depend on an external breached-password checking API. Any local or offline breached-password checking mechanism requires separate technical specification and must not introduce unauthorized network egress.
>
> **Password reset:**
> - Reset tokens must be cryptographically unpredictable.
> - Only a secure hash of each reset token may be stored.
> - Reset tokens expire after 15 minutes.
> - Each reset token may be used only once.
> - Successful password reset invalidates the consumed reset token and all existing active sessions.
> - The reset-token delivery channel remains undecided and requires a separate owner decision.
> - Reset initiation and confirmation responses must not disclose whether an account exists.
>
> **Password change:**
> - Authenticated password changes require valid authentication and CSRF protection.
> - Successful password changes invalidate all existing active sessions, including the session used to perform the change, requiring fresh authentication.
>
> **Session lifecycle:**
> - Idle session timeout: 30 minutes.
> - Absolute session lifetime: 7 days.
> - Both idle and absolute expiration must be enforced server-side.
> - The session data model must distinguish idle expiration from absolute expiration.
> - Session expiry must be checked on every authenticated request. MongoDB TTL cleanup is not an authorization mechanism.
> - Existing D-P5-01 server-side session architecture remains unchanged.
>
> **CSRF protection:**
> - Authenticated state-changing requests use a session-bound synchronizer CSRF token.
> - Unauthenticated password-reset confirmation uses a reset-flow-bound CSRF mechanism.
> - The reset-flow mechanism must be bound to the reset transaction, must not expose the raw reset token unnecessarily, and must be validated server-side.
> - Exact token transport, endpoint payloads and implementation details remain subject to technical specification.
>
> **Security restrictions:**
> - Passwords, raw reset tokens, session tokens and CSRF tokens must not appear in application logs.
> - Reset-token hashes and session records must be protected against unauthorized access.
> - Expired, consumed or revoked credentials must be rejected even if database TTL cleanup has not yet occurred.

Approved decision boundaries: the reset-token delivery channel requires a separate owner decision; any local/offline breached-password mechanism and exact token transport, endpoint payloads and implementation details require separate technical specification with no unauthorized network egress. Approved D-P5-07 uses MongoDB-backed atomic sliding-window counters per IP/account with recommended defaults of 10 failed attempts/account and 30/IP per 15-minute window triggering a fixed 15-minute lockout, no permanent lockout, and generic `429` responses; exact thresholds, lockout duration, trusted-proxy IP attribution and cleanup details remain pending technical specification. MongoDB TTL cleanup is background-only and never an authorization or credential-expiry mechanism under approved D-P5-10 Option A; the D-P5-05 server-side expiry checks remain authoritative.

### D-P5-10 Approved Decision (Option A — exact owner-approved wording)

> **Owner decision: APPROVED — Option A**
>
> The website shall use a hardened single-host/container deployment with TLS, encryption at rest, secrets supplied through environment variables or an approved secret manager, and a least-privilege MongoDB user.
>
> Outbound network access shall follow a default-deny policy. Egress shall be allowlisted strictly to the OSV API and the pinned official OpenSSF `ossf/malicious-packages` codeload snapshot required by the approved security assessment pipeline. No npm registry installation, package execution, external breached-password API, or other unauthorized outbound service is permitted.
>
> Administrative break-glass access shall not permit assignment grants or access to raw project data. Administrative operations shall remain restricted to metadata-only operational maintenance and shall not bypass owner-scoped authorization or expose protected project contents.
>
> The `ip_hash` audit field shall use HMAC-SHA-256 with a rotating secret. MongoDB TTL cleanup shall be treated exclusively as background data cleanup and shall never serve as an authorization or credential-expiry mechanism. Server-side expiry checks required by D-P5-05 remain authoritative.
>
> Shared sensitive authenticated-response caching remains prohibited under D-P5-02. Authenticated project, assessment, comparison and artifact responses shall continue to use the approved `Cache-Control: no-store` policy.
>
> The following details remain subject to separate technical specification and shall not be treated as resolved by this decision:
>
> 1. Physical hosting provider and exact infrastructure topology.
> 2. Secret-rotation schedule and operational procedure.
> 3. Backup topology, frequency and recovery procedures.
> 4. Trusted-proxy configuration and proxy trust chain.
> 5. Exact network, firewall, DNS and deployment configuration.
>
> This decision does not authorize implementation, additional external services, changes to the security engine, or changes to previously approved authentication, assignment or research methodology decisions.

### D-P5-08 Approved Decision (Option A — exact owner-approved wording)

> **Owner decision: APPROVED — Option A**
>
> Audit logs shall be append-only and hash-chained, with a default retention period of 365 days. An authorized owner-approved incident hold may extend retention beyond the default period.
>
> Access to audit logs shall be restricted as follows:
>
> 1. **Project owners:** May view audit events relating to their own projects and account, subject to ownership verification.
> 2. **Researchers:** May view only their own permitted audit events. They shall not access another researcher's or project owner's private audit history.
> 3. **Administrators:** May access metadata-only operational audit fields. They shall not access raw project data, package contents, passwords, reset tokens, session tokens, CSRF tokens or other credentials.
>
> Auditable events shall include authentication and password-reset activity, uploads, assessments, researcher assignment grants and revocations, and report downloads.
>
> Passwords, raw reset tokens, session tokens, CSRF tokens and raw package contents shall never be written to audit logs or application logs.
>
> The `ip_hash` field shall use HMAC-SHA-256 with a rotating secret in accordance with D-P5-10.
>
> Audit-log integrity shall be protected through append-only access controls and hash chaining. Ordinary user-facing deletion shall not silently rewrite or invalidate historical audit records.
>
> The following details remain subject to separate technical specification:
>
> 1. Exact audit-log schema and field definitions.
> 2. Hash-chain construction and verification procedure.
> 3. Verification frequency and integrity-failure handling.
> 4. Incident-hold authorization, review and release procedure.
> 5. Exact purge mechanism and retention exceptions.
> 6. Administrator metadata visibility boundaries.
>
> This decision does not authorize unrestricted administrative access, cross-owner audit visibility, or logging of sensitive credentials or raw project contents.

Owner final wording approval for D-P5-10 Option A and D-P5-08 Option A is recorded in the Phase 5 final documentation implementation instruction; the exact approved wording above is preserved verbatim and both decisions are `APPROVED` in the §11 register.

### D-P5-03 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> Idempotency shall use an `Idempotency-Key` header scoped by `(owner_id, route, key)` with a configurable TTL whose default is 24 hours and a canonical normalized request hash for equality checks; only explicitly allowlisted orchestration parameters may be normalized for equality, and the allowlist must be documented and bounded. Duplicate-upload hash deduplication (approved D-P5-02 Option A) is evaluated first; assessment idempotency must not override upload deduplication semantics. A repeated key with the same normalized request hash replays the stored response/resource; a repeated key with a different request hash returns `409 IDEMPOTENCY_CONFLICT` (a web-layer code) without executing the engine. Exact normalization rules, allowlisted parameters, concurrency/locking behavior and expiration handling remain subject to separate technical specification.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-03 is `APPROVED` in the §11 register.

### D-P5-04 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> Uploaded inputs, exact engine results and generated reports shall be stored in a dedicated local immutable SHA-256-addressed artifact store outside the web root; raw artifact paths must never be exposed to clients. Proposed size limits: `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, and generated report/download ≤ 100 MB. Every download requires fresh authorization and SHA-256 verification, uses `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and bounded streaming. User-facing deletion of projects/uploads must not rewrite or invalidate immutable research snapshots or append-only audit records (approved D-P5-08 Option A). The exact artifact-store backend/location, retention periods, deletion semantics and interaction with immutable research retention remain subject to separate technical specification.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-04 is `APPROVED` in the §11 register.

### D-P5-06 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> The three OpenSSF error codes shall be mapped to safe upstream-failure responses in the web API only: `OSF_UNSAFE_ARCHIVE_PATH` → `502`, `OSF_UNSAFE_LOCAL_PATH` → `503`, and `OSF_FILE_CHANGED_DURING_SCAN` → `503`. These are upstream/snapshot integrity failures and must never be mapped to `409`, `400` or `422`; they must preserve the existing `completed_with_errors` / partial-result behavior of `openssf_enrichment.py:294-307`, must produce repeated sanitized alerts without echoing raw archive members, internal paths or local filesystem paths, and must never change `src/dep_risk` or approved research semantics.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-06 is `APPROVED` in the §11 register.

### D-P5-07 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> Authentication endpoints shall use MongoDB-backed atomic sliding-window counters scoped per IP and per account. Recommended defaults: 10 failed attempts per account and 30 failed attempts per IP within a 15-minute window trigger a fixed 15-minute lockout; no permanent account lockout. Rate-limited and locked-out responses shall be generic `429` responses that do not disclose whether the account exists. Exact thresholds, lockout duration, trusted-proxy IP attribution and cleanup details remain subject to separate technical specification.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-07 is `APPROVED` in the §11 register.

### D-P5-09 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> Assessments shall execute on a dedicated worker polling a MongoDB-backed durable job queue with lease/heartbeat and stale-job recovery; `assess_dependencies` must never run on the FastAPI event loop. Job states shall be `queued → running → completed | failed | partial`, with `partial` preserving `completed_with_errors` results and the existing `open_findings` / `total_findings` fields. Exact poll interval, lease duration, heartbeat frequency, retry policy and concurrency limits remain subject to separate technical specification.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-09 is `APPROVED` in the §11 register.

### D-P5-11 Approved Decision (exact owner-approved wording)

> **Status: APPROVED**
>
> The website shall perform a lexical duplicate-JSON-key pre-check on uploaded JSON before calling `validate_project_inputs`; rejected uploads return a website API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` response before upload hash deduplication and idempotency checks. `src/dep_risk/input_validation.py` and engine contracts must remain unchanged. The parser carve-out documenting this website-only pre-check versus the documented S1 limitation (`input_validation.py:6-11`) and exact pre-check implementation remain subject to separate technical specification.

Owner approval of this exact wording is recorded in the Phase 5 final documentation implementation instruction; the wording is preserved verbatim and D-P5-11 is `APPROVED` in the §11 register.

### D-P5-12 Approved Decision (documentation consolidation approach — exact owner-approved wording)

> **Owner decision: D-P5-12 documentation consolidation approach is approved.**

Approved approach: complete the approved Phase 5 documentation consolidation across all required documents; preserve exact owner-approved wording and recommendations without reinterpretation or weakening; correct stale authentication and Phase 5 status references in `README.md` and `docs/PROJECT_PROGRESS.md` and label historical test counts accurately; prepare the Phase 5 completion report using `docs/PHASE_COMPLETION_TEMPLATE.md` without claiming Phase 5 is completed; preserve `docs/PHASE_COMPLETION_REGISTER.md` without modification; stop after the report and wait for explicit owner review and final Phase 5 completion approval. No implementation, commit, push, staging, or changes to `src/dep_risk`, `tests`, or approved research methodology are authorized.
