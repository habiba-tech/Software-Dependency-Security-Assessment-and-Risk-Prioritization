# Phase 5 — REST API Specification, Auth/RBAC, and Upload Security

## Status and Scope
- Design artifact only; no FastAPI application code or dependency installation is part of Phase 5.
- Base path: `/api/v1`; content type `application/json`; OpenAPI 3.1 generated from FastAPI + Pydantic v2 schemas.
- Companion docs: `PHASE5_WEBSITE_ARCHITECTURE.md`, `PHASE5_MONGODB_DESIGN.md`, `PHASE5_UI_WIREFRAMES.md`.

## 1. Conventions
- Identifiers: `project_id`, `upload_id` as ObjectId strings; `assessment_id` as UUID string.
- All timestamps UTC ISO-8601; all scores/ranks/evidence come verbatim from `src/dep_risk`.
- Idempotency (proposed): `Idempotency-Key` header on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments`, tracked in `idempotency_keys` keyed by `(owner_id, route, key)` with request hash, original response/resource ID, and TTL metadata. Idempotency TTL and exact orchestration-parameter equality rules are **pending owner decisions**.
- Pagination: `limit` (default 50, max 200), `cursor`/`offset`, `sort`, `filter`; max response size enforced.
- Rate limiting per user/IP on auth, upload, and assessment endpoints.

## 2. Endpoints
| Method | Path | Purpose | Success / Key errors |
|---|---|---|---|
| POST | `/auth/register` | Create developer account | `201` / `409` |
| POST | `/auth/login` | Authenticate and issue token/session | `200` / `401`, `429` |
| POST | `/auth/logout` | Revoke refresh/session token | `204` |
| POST | `/auth/refresh` | Rotate refresh token (Option A only; pending final auth decision) | `200` / `401` |
| GET | `/auth/me` | Current user profile/role | `200` / `401` |
| GET | `/projects` | List owned projects and projects with active researcher assignments | `200` |
| POST | `/projects` | Create project (developer owner only) | `201` / `409` |
| GET | `/projects/{project_id}` | Project detail (owner or active assignment) | `200` / `403`, `404` |
| PATCH | `/projects/{project_id}` | Update metadata (owner only) | `200` / `403`, `404` |
| DELETE | `/projects/{project_id}` | Soft-delete project (owner only) | `204` / `403`, `404` |
| POST | `/projects/{project_id}/assignments` | Grant researcher read-only assignment (owner-only authority, proposed pending final owner confirmation) | `201` / `403`, `409` |
| DELETE | `/projects/{project_id}/assignments` | Revoke researcher assignment (owner-only authority, proposed pending final owner confirmation) | `204` / `403`, `404` |
| POST | `/projects/{project_id}/uploads` | Upload `package.json` + `package-lock.json` | `201` / `400`, `409`, `413`, `422` |
| GET | `/uploads/{upload_id}` | Upload metadata/validation summary | `200` / `404` |
| POST | `/projects/{project_id}/assessments` | Start async S1–S5 assessment (owner only) | `202` / `400`, `409`, `422`, `429` |
| GET | `/assessments/{assessment_id}` | Status, provenance, bounded projections, and artifact link when oversized | `200` / `404` |
| GET | `/assessments/{assessment_id}/status` | Lightweight job status | `200` / `404` |
| GET | `/assessments/{assessment_id}/findings` | Paginated/filterable findings by approach (`A`/`B`/`C`), including unranked/excluded entries | `200` / `404` |
| GET | `/assessments/{assessment_id}/scores` | Score distributions, tier counts, rankings | `200` / `404` |
| GET | `/assessments/{assessment_id}/sensitivity` | SA1–SA10 15 variants and metrics | `200` / `404` |
| GET | `/assessments/{assessment_id}/report` | Safe streamed download of exact engine JSON or generated report artifact | `200` / `404` |
| GET | `/projects/{project_id}/assessments` | Assessment history | `200` / `404` |
| POST | `/assessments/compare` | Compare two completed assessments | `200` / `400`, `404` |
| GET | `/research/overview` | Curated read-only E3/E4 preparation summary and future Phase 10 results from MongoDB; no direct `evaluation/` access | `200` / `403` |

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
- **Proposed status mapping (web-API behaviour only; not implemented):** `400` S1 invalid (`S5_S1_INVALID`) and `S5_S2_INVALID`–`S5_S4_INVALID`; `401` unauthenticated; `403` forbidden / missing active assignment; `404` not found; `409` verified `FindingAlignmentError` codes or duplicate-state/idempotency conflict (`IDEMPOTENCY_CONFLICT`); `413` upload too large; `422` schema/snapshot validation; `429` rate limited; `502/503` OSV/OpenSSF upstream failures; `500` generic unexpected error. `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are CL-5 finding warning codes (`finding_builder.py:369`, `:378`), not alignment exceptions; they are preserved as warnings on a completed assessment and never mapped to `409`. Exact mapping for `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_UNSAFE_LOCAL_PATH`, and `OSF_FILE_CHANGED_DURING_SCAN` is **pending confirmation**.
- Verified source identifiers only: OpenSSF `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`, `OSF_INVALID_JSON`; OSV `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS`; pipeline `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID`; verified `FindingAlignmentError` codes (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`); CL-5 finding warning codes (`S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT`, `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE`), preserved as warnings on positive CL-5 matches rather than alignment exceptions. No invented identifiers.
- Upstream HTTP/network failures → `502/503`; unsafe archive/index/local-snapshot input → sanitized `422/502` without extracting unsafe members or echoing raw paths. Always preserve `unknown` vs `not_found_in_snapshot` vs confirmed findings; `unknown` is never safe or not vulnerable.

## 4. Authentication and Authorization Design
- Passwords hashed with Argon2id or bcrypt; minimum length and breached-password check design.
- **Final auth mechanism pending owner decision (not implemented):**
  - **Option A — JWT short-lived access token plus rotating refresh token stored hashed in `sessions` (TTL):** stateless access checks and straightforward horizontal scaling; trade-offs are revocation latency, refresh-token rotation/replay detection, short access-token TTL, and XSS risk if tokens are stored in JavaScript.
  - **Option B — Server-side session in `sessions` with secure `HttpOnly`, `Secure`, `SameSite=Strict` cookie plus CSRF protection:** immediate revocation via MongoDB, no bearer token in JavaScript storage, simpler auditability; trade-offs are a database lookup per request, CSRF middleware, and shared session storage for scaling.
  - **Proposed recommendation — pending final owner decision:** Option B for the single trusted Track B web application; revisit JWT only if multi-service or mobile API clients become required. Option B is not a permanently approved architectural decision.
- RBAC:
  - `developer` (owner): full CRUD on own projects/uploads/assessments/findings/reports; sole authority to grant/revoke researcher assignments (**owner-only, proposed pending final owner confirmation**).
  - `researcher`: read-only access to curated `GET /research/overview` summaries and project data only while an active `project_assignments` record exists; no writes, deletes, assessment runs, assignment management, or ground-truth creation; no administrative privileges.
  - `admin`: user management and operational maintenance only; never accesses raw secrets, other users' project data without explicit authorization, or executes packages.
- Authorization enforced in repository queries via `owner_id` plus active assignment check; every resource access validates ownership (IDOR prevention).
- Assignment revocation is enforced on subsequent access checks; cached-data revocation behaviour is **pending**.
- TLS required; secrets from environment/secret manager; audit logging of auth events; rate limits and account lockout on repeated failures.

## 5. Upload Security Design
- Accept only `package.json` and `package-lock.json` as UTF-8 JSON text; strict size limits (design target: `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, configurable).
- Reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks, path traversal, and non-regular content; no extraction and no npm commands.
- Parse with stdlib `json.loads` exclusively through `src/dep_risk/input_validation.validate_project`; S1 limitations documented (`input_validation.py:6-11`: duplicate JSON keys undetectable after `json.loads`; unsupported lockfile detected only when `package-lock.json` missing).
- Enforce `SUPPORTED_LOCKFILE_VERSIONS = {2, 3}` from `constants.py:30`; no coexisting lockfile conflict-rule assumption.
- Compute SHA-256 of both files; store immutable copies outside the web root; return `artifact_refs` + `validation_summary` rather than raw contents.
- Duplicate uploads for the same `(project_id, package_json_sha256, package_lock_sha256)` return the existing upload instead of creating a new one.
- Never execute, install, update, auto-remediate, or sandbox assessed packages; never write truth labels or run experiments from upload endpoints.

## 6. Idempotency and Duplicate Handling
- Exact paths: `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments`.
- `idempotency_keys` is keyed by `(owner_id, route, key)` and stores the request hash, original response status (`201`/`202`) and resource ID, plus TTL metadata.
- Identical replay of the same key and request returns the original `201`/`202` response and resource reference; reuse of the same key with a different payload returns `409 IDEMPOTENCY_CONFLICT`.
- Duplicate uploads with identical `(project_id, package_json_sha256, package_lock_sha256)` return the existing upload.
- Duplicate assessments are deduplicated only when the same `upload_id` and identical orchestration parameters are supplied; otherwise a new immutable assessment is created.
- Exact TTL and orchestration-parameter equality rules are **pending owner decisions**.

## 7. Researcher Assignments and Access Rules
- `POST /projects/{project_id}/assignments` grants `scope: "read_only"` to a `researcher_id` for `project_id`; `DELETE /projects/{project_id}/assignments` revokes it (`revoked_at` set).
- Owner-only grant/revoke authority is **proposed pending final owner confirmation**; no administrator grant path and no escalation to developer write permissions.
- Active assignment (`revoked_at` is null) is checked on every read; revocation is enforced on subsequent access checks; cached-data revocation behaviour is **pending**.
- Assignment grants/revocations are recorded in `audit_logs`.

## 8. Artifact and Large-Result Responses
- MongoDB imposes a 16 MB BSON document limit; website collections target ≤ 8 MB per document. Never assume a complete `_jsonable` engine result or generated report fits inline.
- Store the exact serialized `_jsonable` engine result and generated reports as immutable, SHA-256-addressed artifacts outside the web root; do not modify, truncate, or reserialize the original engine output.
- `GET /assessments/{assessment_id}` returns metadata, `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, size classification, and bounded projections; large responses include an artifact download link.
- `GET /assessments/{assessment_id}/report` streams the artifact safely with bounded size handling; final report/download size limits and artifact-store technology/location are **pending owner decisions**.
- Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, `score: float | null`, `unranked_or_excluded`, and all evidence/status fields verbatim; never coerce null to zero or `i + 1`, and never compute scores/ranks client-side.
