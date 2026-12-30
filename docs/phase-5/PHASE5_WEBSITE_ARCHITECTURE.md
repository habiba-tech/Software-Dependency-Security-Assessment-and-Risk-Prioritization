# Phase 5 — Website Architecture and UI Design (Design Deliverable)

## Status and Scope Boundary
- Phase 5 is an **architecture and UI design** deliverable: requirements, specifications, schemas, contracts, and wireframes only. No frontend/backend application code is implemented in Phase 5.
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
- **Performance:** OSV/OpenSSF enrichment can be slow; assessment requests run as asynchronous jobs with status polling; UI remains responsive.
- **Security/privacy:** TLS, owner-scoped authorization, encryption at rest, secret management, audit logging, no secrets or raw package contents in logs.
- **Usability/accessibility:** responsive dark cybersecurity theme, WCAG 2.1 AA contrast and keyboard navigation.
- **Testability:** contract-tested REST API, offline engine fixtures, no live malicious package execution.

## 3. System Architecture
```text
Browser (React + TypeScript + Tailwind CSS + Recharts)
        |  HTTPS / REST JSON (auth mechanism pending owner decision:
        |  Option A JWT + rotating refresh OR proposed Option B
        |  server-side session + HttpOnly SameSite=Strict cookie + CSRF)
        v
FastAPI application (/api/v1)  [proposed design; not implemented]
  |-- Auth & RBAC middleware / request-ID middleware
  |-- Idempotency & active-assignment checks
  |-- Routers: auth, projects, assignments, uploads, assessments,
  |            findings, reports, research
  |-- Pydantic v2 request/response schemas
  |-- Service layer (orchestration, validation, job management)
  |-- Repository layer (PyMongo)
  |-- engine_adapter  --->  src/dep_risk (S0-S5, unchanged)
  |                          input_validation.validate_project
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
- Outbound network is restricted to the OSV API and the official OpenSSF `ossf/malicious-packages` codeload snapshot; no npm registry package installation or script execution.
- Long assessments are handled by an async job runner (Phase 7 decision: in-process background tasks vs dedicated worker/queue).
- Artifact-store technology/location and final report/download size limits are **pending owner decisions**.

## 4. Frontend Architecture
- **Tooling:** Vite + React + TypeScript (strict mode) + Tailwind CSS + Recharts + React Router.
- **Layers:**
  - `AppShell`: dark sidebar, topbar, user menu, global notifications.
  - `pages/`: Overview, Projects, Upload & Analyze, Findings, Risk Rankings, Sensitivity, History & Compare, Research, Reports, Settings, Login/Register.
  - `features/`: auth, projects, upload, assessment, findings, rankings, sensitivity, history, research, reports.
  - `components/ui/`: buttons, tables, badges, drawers, cards, modals, skeletons, alert banners.
  - `api/`: typed REST client with auth headers, retries for idempotent GETs, error-envelope parsing.
  - `types/`: TypeScript interfaces mirroring `Finding`, `ScoredFinding`, `ScoreParameters`, `SensitivityVariantResult`, `compare_rankings` output.
  - `theme/`: Tailwind dark design tokens (see `PHASE5_UI_WIREFRAMES.md`).
- **Rules:** no client-side score computation, no hardcoded severity/risk thresholds, no fabricated findings; all values rendered from API responses produced by `src/dep_risk`.

## 5. Backend Architecture
- **Framework:** Python + FastAPI with Uvicorn; Pydantic v2 schemas; OpenAPI 3.1 generated automatically.
- **Modules (planned):**
  - `api/v1/routers/`: `auth.py`, `projects.py`, `uploads.py`, `assessments.py`, `findings.py`, `reports.py`, `research.py`.
  - `schemas/`: request/response models and error envelope.
  - `services/`: auth service, project service, upload service, assessment orchestration, job manager, report builder.
  - `repositories/`: PyMongo data access with owner-scoped query filters.
  - `engine/engine_adapter.py`: sole bridge to `src/dep_risk`.
  - `core/`: config (env/secret store), logging, error mapping, security headers, rate limiting.
- **Job state machine:** `queued → running → completed | failed | partial`; partial results and engine warnings are preserved.
- **Authentication options (pending final owner decision; not implemented):**
  - **Option A — JWT access tokens with rotating refresh tokens:** stateless access verification and easier horizontal scaling; trade-offs are revocation latency, refresh-token rotation/replay-detection complexity, short access-token TTL, and XSS exposure risk if tokens are stored in JavaScript.
  - **Option B — Server-side sessions with secure `HttpOnly` `SameSite=Strict` cookies and CSRF protection:** immediate revocation via the `sessions` collection, no bearer token in JavaScript storage, simpler auditability, and a natural fit for MongoDB/PyMongo; trade-offs are a database lookup per request, CSRF middleware, and shared session storage for horizontal scaling.
  - **Proposed recommendation — pending final owner decision:** Option B for the single trusted Track B web application; revisit JWT only if multi-service or mobile API clients become required. Option B is not a permanently approved architectural decision.
- **Authorization (proposed):** owner-only access to owned projects; researchers read projects only with an active `project_assignments` record and never write or delete project resources; project ownership isolation remains intact. Assignment authority is **owner-only, proposed pending final owner confirmation**. Revocation is enforced on subsequent access checks; cached-data revocation behaviour is **pending**.
- **Idempotency (proposed):** `Idempotency-Key` on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments` backed by `idempotency_keys`; idempotency TTL and exact orchestration-parameter equality rules are **pending owner decisions**.
- **Artifact handling (proposed):** engine adapter writes the exact serialized `_jsonable` result and generated reports to the immutable SHA-256-addressed artifact store without modification, truncation, or reserialization; MongoDB stores metadata plus bounded projections.
- **Proposed engine error mapping (web-API behaviour only; not implemented in code):** upstream HTTP/network failures (`OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`) → `502/503` as appropriate; unsafe archive/index/local-snapshot input (`OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`) → sanitized `422/502` as appropriate; `S5_S1_INVALID`–`S5_S4_INVALID` → `400`; verified `FindingAlignmentError` codes → `409`. `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are CL-5 finding warning codes (`finding_builder.py:369`, `:378`), not alignment exceptions; they remain preserved warnings on a completed assessment and are never mapped to `409`. Exact mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation**. Always preserve `unknown` vs `not_found_in_snapshot` vs confirmed security findings; never describe `unknown` as safe or not vulnerable.

## 6. Existing Engine Integration Contract
From verified source:
1. `input_validation.validate_project(...)` → S1 `ValidationResult` (v2/v3 enforced by `SUPPORTED_LOCKFILE_VERSIONS = {2,3}` in `src/dep_risk/constants.py:30`; documented duplicate-JSON-key limitation in `input_validation.py:6-11`).
2. `dependency_parser.parse_dependencies(validation_result)` → S2 `DependencyParseResult`.
3. `osv_enrichment.enrich_dependencies_with_osv(parse_result, assessment_timestamp=..., ...)` → S3 `OSVEnrichmentResult`; HTTP `200` enforced in `osv_client.py:266-267`; positive match retained per CL-5 (`osv_enrichment.py:434-466`).
4. `openssf_enrichment.enrich_dependencies_with_openssf(parse_result, snapshot_ref=..., assessment_timestamp=..., ...)` → S4 `OpenSSFMaliciousEnrichmentResult`; HTTP `200` and archive guards in `openssf_client.py:1077-1079`, `:1143-1146`; exact npm version match only (`openssf_enrichment.py:193-211`).
5. `pipeline.assess_dependencies(validation_result, parse_result, osv_result, openssf_result, run_sensitivity=True)` (`pipeline.py:68-172`) consumes S1–S4 results and returns a serializable dict with `validation`, `alignment`, `findings`, `scoring`, `evaluation`, `sensitivity`, `counts`, `limitations`.
- **Critical contract detail:** `assess_dependencies` does **not** call S1–S4 itself; the backend orchestrates them and passes their results. It fails closed on invalid/conflicting input (`_failed_result`, `pipeline.py:41-65`).
- The adapter persists the exact serialized `_jsonable` result unchanged as a SHA-256-addressed artifact (never modifying, truncating, or reserializing it), including `pre_cap_scores`, `capped_scores`, `saturation`, `evidence_status`, `explanation`, `verified_vulnerability_count`, `warnings`, `missing_severity_vuln_ids`, `unranked_or_excluded`, `RQ1 not_evaluated`, and `RQ3` limitations; MongoDB stores only `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded projections.
- **Frozen contract:** constants in `constants.py:6-30`, A/B/C formulas in `scoring.py:195-257`, nine tie-breakers in `scoring.py:317-330`, SA1–SA10 in `sensitivity.py:170-326`, metrics in `evaluation.py:96-306` are never reimplemented or overridden by the website.

## 7. Error Handling and Logging
- Structured JSON logs with `request_id`, `assessment_id`, `project_id`, stage code, duration; never log secrets, tokens, credentials, or raw package contents.
- Error envelope: `{"code": "...", "message": "...", "details": {...}, "request_id": "..."}`; engine codes preserved in `details` where safe.
- **Proposed HTTP status policy (web-API behaviour only; not implemented):** `400` S1 invalid (`S5_S1_INVALID`), `404` unknown resource, `409` alignment conflict / idempotency conflict, `413` upload too large, `422` schema/snapshot validation error, `429` rate limit, `502/503` upstream OSV/OpenSSF failures, `500` unexpected error with generic message. Mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation**.
- Verified source identifiers only: OpenSSF `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`; OSV `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`; pipeline `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID`; verified `FindingAlignmentError` codes from `finding_builder.py` (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`); CL-5 finding warning codes from `finding_builder.py` (`S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT`, `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE`), preserved as warnings on positive CL-5 matches rather than alignment exceptions. No invented identifiers.
- `unknown`, `not_found_in_snapshot`, and confirmed security findings remain distinct; `unknown` is never safe or not vulnerable.
- Failed/partial assessments keep their records and error codes; only safe read retries use backoff; repeated `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, or alignment conflicts raise operational alerts.

## 8. Privacy and Data Protection
- Per-owner project isolation with authorization checks on every query (prevents IDOR).
- TLS in transit; encryption at rest for MongoDB and artifact store/backups.
- Credentials via environment/secret manager, least-privilege MongoDB user, never committed.
- Minimal retention with user export/delete while preserving immutable research-snapshot integrity.
- Audit logs for uploads, assessments, report downloads, and auth events.
- Uploaded lockfiles and findings are not shared across users without consent; researcher views are de-identified by default and show curated read-only summaries stored in MongoDB, with no direct `evaluation/` filesystem access.
- Researcher assignment revocation is enforced on subsequent access checks; cached-data revocation behaviour is **pending**.

## 9. Testing Strategy (defined in Phase 5; executed in Phase 8)
- **Unit:** Pydantic schemas, engine adapter status/error mapping, repository query filters, auth helpers.
- **Integration:** FastAPI `TestClient` with offline cached engine fixtures; OSV/OpenSSF mocked; no malicious packages and no live npm installs.
- **Contract:** OpenAPI schema validation and typed frontend/backend type parity.
- **Security:** upload fuzzing, path traversal, IDOR/authorization, active-assignment and revocation checks, idempotency replay/conflict, rate limits, secret-leak log checks, dependency confinement.
- **Data integrity:** BSON size guard (8 MB target / 16 MB limit), artifact SHA-256 integrity and exact-byte preservation, nullable rank/severity preservation (`null` never `0` or `i + 1`), `unranked_or_excluded` and evidence-status preservation, no client-side scoring.
- **UI (Phase 8 testing scope):** component tests, accessibility checks (WCAG 2.1 AA), responsive layout checks (1440px desktop, 1024px tablet, 375px mobile), mock-data labeling checks.
- **End-to-end:** offline upload → assessment → findings → A/B/C rankings → sensitivity → streamed report download.
- **Regression:** existing `python -m pytest -rs` (`525 passed, 1 skipped`) remains untouched and green.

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
