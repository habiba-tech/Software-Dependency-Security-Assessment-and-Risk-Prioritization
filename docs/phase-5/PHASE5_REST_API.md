# Phase 5 — REST API Specification, Auth/RBAC, and Upload Security

## Status and Scope
- Design artifact only; no FastAPI application code or dependency installation is part of Phase 5. Phase 5 remains `PENDING APPROVAL`.
- Owner decision **D-P5-01 — Authentication Architecture: APPROVED — Option B (server-side MongoDB sessions)**; D-P5-02–D-P5-12 remain **PENDING OWNER APPROVAL** (see `PHASE5_WEBSITE_ARCHITECTURE.md` §11).
- Base path: `/api/v1`; content type `application/json`; OpenAPI 3.1 generated from FastAPI + Pydantic v2 schemas.
- Companion docs: `PHASE5_WEBSITE_ARCHITECTURE.md`, `PHASE5_MONGODB_DESIGN.md`, `PHASE5_UI_WIREFRAMES.md`.

## 1. Conventions
- Identifiers: `project_id`, `upload_id` as ObjectId strings; `assessment_id` as UUID string.
- All timestamps UTC ISO-8601; all scores/ranks/evidence come verbatim from `src/dep_risk`.
- **Approved authentication (D-P5-01 Option B):** server-side MongoDB session with an opaque token sent only in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie; no JWT, no bearer token, no `/auth/refresh`, no token in JavaScript/localStorage. All cookie-authenticated state-changing requests require `X-CSRF-Token` (CSRF strategy detail pending under D-P5-05); server-side session revocation takes effect immediately. Authentication and rate-limit errors are generic to avoid account/resource enumeration and cross-owner existence leaks.
- Idempotency (proposed): `Idempotency-Key` header on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments`, tracked in `idempotency_keys` keyed by `(owner_id, route, key)` with request hash, original response/resource ID, and TTL metadata. Idempotency TTL and exact orchestration-parameter equality rules are **pending owner decisions under D-P5-03**.
- Pagination: `limit` (default 50, max 200), `cursor`/`offset`, `sort`, `filter`; max response size enforced.
- Rate limiting per user/IP on auth, upload, and assessment endpoints; exact thresholds and lockout policy are **pending under D-P5-07**.

## 2. Endpoints
| Method | Path | Purpose | Success / Key errors |
|---|---|---|---|
| POST | `/auth/register` | Create developer account | `201` / `409`, `429` |
| POST | `/auth/login` | Authenticate, rotate session and set `HttpOnly`/`Secure`/`SameSite=Strict` session cookie + CSRF token | `200` / `401`, `429` |
| POST | `/auth/logout` | Revoke server-side session (CSRF required) | `204` / `401`, `403` |
| GET | `/auth/me` | Current user profile/role | `200` / `401` |
| POST | `/auth/password-reset` | Request single-use, short-lived, securely hashed password-reset token (generic response; lifecycle pending under D-P5-05) | `202` / `429` |
| POST | `/auth/password-reset/confirm` | Consume reset token and set new password; rotate/revoke sessions (CSRF required; pending under D-P5-05) | `200` / `400`, `401`, `429` |
| POST | `/auth/change-password` | Change password for authenticated user and rotate/revoke sessions (CSRF required; pending under D-P5-05) | `200` / `401`, `403`, `429` |
| GET | `/auth/sessions` | List current user's active sessions (pending under D-P5-05) | `200` / `401` |
| DELETE | `/auth/sessions/{session_id}` | Revoke a specific session owned by the current user (CSRF required; pending under D-P5-05) | `204` / `401`, `403`, `404` |
| GET | `/projects` | List owned projects and projects with active researcher assignments | `200` |
| POST | `/projects` | Create project (developer owner only; CSRF required) | `201` / `403`, `409` |
| GET | `/projects/{project_id}` | Project detail (owner or active assignment) | `200` / `404` |
| PATCH | `/projects/{project_id}` | Update metadata (owner only; CSRF required) | `200` / `403`, `404` |
| DELETE | `/projects/{project_id}` | Soft-delete project (owner only; CSRF required) | `204` / `403`, `404` |
| POST | `/projects/{project_id}/assignments` | Grant researcher read-only assignment (owner-only authority, proposed pending under D-P5-02; CSRF required) | `201` / `403`, `409` |
| DELETE | `/projects/{project_id}/assignments?researcher_id={researcher_id}` | Revoke researcher assignment using required `researcher_id` query parameter (owner-only authority, proposed pending under D-P5-02; CSRF required) | `204` / `403`, `404` |
| POST | `/projects/{project_id}/uploads` | Upload `package.json` + `package-lock.json` (CSRF required) | `201` / `400`, `403`, `409`, `413`, `422` |
| GET | `/uploads/{upload_id}` | Upload metadata/validation summary | `200` / `404` |
| POST | `/projects/{project_id}/assessments` | Start async S1–S5 assessment (owner only; CSRF required) | `202` / `400`, `403`, `409`, `422`, `429` |
| GET | `/assessments/{assessment_id}` | Status, provenance, bounded projections, and authorized artifact link when oversized | `200` / `404` |
| GET | `/assessments/{assessment_id}/status` | Lightweight job status | `200` / `404` |
| GET | `/assessments/{assessment_id}/findings` | Paginated/filterable findings by approach (`A`/`B`/`C`), including unranked/excluded entries | `200` / `404` |
| GET | `/assessments/{assessment_id}/scores` | Score distributions, tier counts, rankings | `200` / `404` |
| GET | `/assessments/{assessment_id}/sensitivity` | SA1–SA10 15 variants and metrics | `200` / `404` |
| GET | `/assessments/{assessment_id}/report` | Authorized, hash-verified, safe-header bounded stream of exact engine JSON or generated report artifact | `200` / `404` |
| GET | `/projects/{project_id}/assessments` | Assessment history | `200` / `404` |
| POST | `/assessments/compare` | Compare two completed assessments; authorize **both** project IDs with no cross-owner existence leaks (CSRF required) | `200` / `400`, `404` |
| GET | `/research/overview` | Curated read-only E3/E4 preparation summary and future Phase 10 results from MongoDB; no direct `evaluation/` access | `200` / `403` |
| GET | `/audit-logs` | Paginated owner-scoped read of the caller's audit events (visibility/retention pending under D-P5-08) | `200` / `401` |

`GET /research/experiments` is deferred until Phase 10; no RQ1–RQ3 execution or ground-truth labels exist in Phase 5.

## 3. Error Envelope
```json
{
  "code": "S5_S1_INVALID",
  "message": "Sanitized human-readable message",
  "details": {"stage": "S1"},
  "request_id": "..."
}
```
- **Proposed status mapping (web-API behaviour only; not implemented):** `400` S1 invalid (`S5_S1_INVALID`) and `S5_S2_INVALID`–`S5_S4_INVALID`; `401` generic unauthenticated; `403` explicit role/CSRF denial (`CSRF_TOKEN_INVALID`); `404` unknown or out-of-scope resource (no cross-owner existence leak, including missing active assignment); `409` verified `FindingAlignmentError` codes or duplicate-state/idempotency conflict (`IDEMPOTENCY_CONFLICT`, a web-layer code); `413` upload too large; `422` schema/snapshot validation; `429` generic rate limit; `502/503` OSV/OpenSSF upstream failures; `500` generic unexpected error. `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are CL-5 finding warning codes (`finding_builder.py:384`, `:393`), not alignment exceptions; they are preserved as warnings on a completed assessment and never mapped to `409`. Exact mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation under D-P5-06**.
- Verified source identifiers only: OpenSSF `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`; OSV `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`; pipeline `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID`; verified `FindingAlignmentError` codes (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`); CL-5 finding warning codes (`S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT`, `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE`), preserved as warnings on positive CL-5 matches rather than alignment exceptions. Web-layer codes `CSRF_TOKEN_INVALID` and `IDEMPOTENCY_CONFLICT` are API-only, not engine identifiers. No invented engine identifiers.
- Upstream HTTP/network failures → `502/503`; unsafe archive/index/local-snapshot input → sanitized `422/502` without extracting unsafe members or echoing raw paths. Always preserve `unknown` vs `not_found_in_snapshot` vs confirmed findings; `unknown` is never safe or not vulnerable.

## 4. Authentication and Authorization Design
- Passwords hashed with Argon2id or bcrypt; minimum length and breached-password check design; credentials, session/CSRF/password-reset tokens and sensitive package contents are redacted from logs.
- **Approved authentication mechanism (D-P5-01 Option B; not implemented in Phase 5):**
  - Server-side session in MongoDB `sessions` with an opaque token stored hashed (`token_hash`); `HttpOnly`, `Secure`, `SameSite=Strict` cookie; CSRF protection (`X-CSRF-Token`) for all cookie-authenticated state-changing requests; server-side session revocation, rotation on login/logout/password change and session fixation protection.
  - No JWT access tokens, no rotating refresh tokens, no `/auth/refresh`, and no token in JavaScript/localStorage. Previous Option A is not selected.
  - Password-reset, password-change and detailed session lifecycle (idle/absolute TTL, lockout, breached-password policy, CSRF strategy detail) remain **pending under D-P5-05**; single-use, short-lived, securely hashed password-reset tokens are a documented requirement, not an approved final design.
- RBAC:
  - `developer` (owner): full CRUD on own projects/uploads/assessments/findings/reports, own session/audit views; sole authority to grant/revoke researcher assignments (**owner-only, proposed pending under D-P5-02**).
  - `researcher`: read-only access to curated `GET /research/overview` summaries and project data only while an active `project_assignments` record exists; no writes, deletes, assessment runs, assignment management, or ground-truth creation; no administrative privileges.
  - `admin`: user management and operational maintenance only; never accesses raw secrets, other users' project data without explicit authorization, or executes packages; administrative break-glass access is **pending under D-P5-10**.
- Authorization enforced in repository queries via `owner_id` plus active assignment check on every protected resource read and artifact download; comparison requests authorize **both** project IDs; no cross-owner existence leaks (IDOR prevention).
- Assignment revocation invalidates access immediately on subsequent checks; no sensitive cross-user cached responses; cached-data revocation behaviour is **pending under D-P5-02**.
- TLS required; secrets from environment/secret manager; append-only audit logging of auth events with bounded retention and tamper protection (**D-P5-08** pending); generic authentication and rate-limit error responses; rate limits and account lockout thresholds **pending under D-P5-07**.

## 5. Upload Security Design
- Accept only `package.json` and `package-lock.json` as UTF-8 JSON text; strict size limits and bounded upload memory/processing (design target: `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, configurable).
- Reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks, path traversal, and non-regular content; no extraction and no npm commands.
- Parse with stdlib `json.loads` exclusively through `src/dep_risk/input_validation.validate_project_inputs(project_path)` (`src/dep_risk/input_validation.py:219`); S1 limitations documented (`input_validation.py:6-11`: duplicate JSON keys undetectable after `json.loads`; unsupported lockfile detected only when `package-lock.json` missing). Duplicate JSON-key policy is **pending under D-P5-11**.
- Enforce `SUPPORTED_LOCKFILE_VERSIONS = {2, 3}` from `constants.py:30`; no coexisting lockfile conflict-rule assumption.
- Compute SHA-256 of both files; store immutable copies outside the web root; return `artifact_refs` + `validation_summary` rather than raw contents or raw artifact paths.
- Duplicate uploads for the same `(project_id, package_json_sha256, package_lock_sha256)` return the existing upload instead of creating a new one.
- Never execute, install, update, auto-remediate, or sandbox assessed packages; never write truth labels or run experiments from upload endpoints.

## 6. Idempotency and Duplicate Handling
- Exact paths: `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments`.
- `idempotency_keys` is keyed by `(owner_id, route, key)` and stores the request hash, original response status (`201`/`202`) and resource ID, plus TTL metadata.
- Identical replay of the same key and request returns the original `201`/`202` response and resource reference; reuse of the same key with a different payload returns `409 IDEMPOTENCY_CONFLICT`.
- Duplicate uploads with identical `(project_id, package_json_sha256, package_lock_sha256)` return the existing upload.
- Duplicate assessments are deduplicated only when the same `upload_id` and identical orchestration parameters are supplied; otherwise a new immutable assessment is created.
- Exact TTL and orchestration-parameter equality rules are **pending owner decisions under D-P5-03**.

## 7. Researcher Assignments and Access Rules
- `POST /projects/{project_id}/assignments` grants `scope: "read_only"` to a `researcher_id` for `project_id`; `DELETE /projects/{project_id}/assignments?researcher_id={researcher_id}` requires the `researcher_id` query parameter and revokes it (`revoked_at` set).
- Owner-only grant/revoke authority is **proposed pending under D-P5-02**; no administrator grant path and no escalation to developer write permissions.
- Active assignment (`revoked_at` is null) is checked on every read; revocation invalidates access immediately on subsequent checks; no sensitive cross-user cached responses; cached-data revocation behaviour is **pending under D-P5-02**.
- Assignment grants/revocations are recorded in append-only `audit_logs`.

## 8. Artifact and Large-Result Responses
- MongoDB imposes a 16 MB BSON document limit; website collections (including `sensitivity_runs`) target ≤ 8 MB per document. Never assume a complete `_jsonable` engine result or generated report fits inline.
- **Canonical serialization boundary:** at assessment completion the engine adapter serializes `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, computes SHA-256 over those bytes, writes the immutable SHA-256-addressed artifact outside the web root, and stores `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification and bounded projections in MongoDB; the artifact is never modified, truncated, or reserialized afterward and is the canonical source for `assessments.projections`, `findings`, and `sensitivity_runs`.
- `GET /assessments/{assessment_id}` returns metadata, `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded projections; large responses include an authorized artifact download link. Raw artifact paths are never exposed to clients.
- `GET /assessments/{assessment_id}/report` requires owner/active-assignment authorization, verifies the artifact SHA-256 before download, and streams with safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`) and bounded size handling; final report/download size limits and artifact-store technology/location are **pending owner decisions under D-P5-04**.
- Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, `score: float | null` (including `score_a/b/c` and applicable breakdown fields where upstream is unavailable), `unranked_or_excluded`, and all evidence/status fields verbatim; never coerce null to zero or `i + 1`, and never compute scores/ranks client-side.

## 9. Security Requirements Checklist
1. Owner and active-assignment authorization on every protected resource read.
2. Owner/active-assignment authorization for every artifact download.
3. Authorization for both project IDs in comparison requests.
4. No cross-owner existence leaks (generic `401`/`429`, out-of-scope resources return `404`).
5. Immediate access invalidation after assignment revocation.
6. No sensitive cross-user cached responses.
7. Bounded upload memory and processing.
8. Rejection of archives, executables, symlinks and path traversal.
9. No package installation or execution.
10. Artifact SHA-256 verification before download.
11. Safe download headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
12. Bounded download streaming.
13. Generic authentication and rate-limit error responses.
14. Single-use, short-lived, securely hashed password-reset tokens (lifecycle pending under D-P5-05).
15. Session rotation and fixation protection.
16. CSRF protection for cookie-authenticated state-changing requests.
17. Append-only audit logging with appropriate retention and tamper protection (pending under D-P5-08).
18. Redaction of credentials, tokens and sensitive package contents from logs.
19. Egress allowlisting for OSV and the pinned OpenSSF codeload source (pending under D-P5-10).

## 10. Owner Decision Status
D-P5-01 is **APPROVED — Option B (server-side MongoDB sessions)**. D-P5-02 through D-P5-12 remain **PENDING OWNER APPROVAL**; see `PHASE5_WEBSITE_ARCHITECTURE.md` §11 for the full decision register.
