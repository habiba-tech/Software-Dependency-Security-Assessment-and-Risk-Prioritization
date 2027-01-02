# Phase 7 — Technical Specifications and Backend Blueprint (DRAFT FOR OWNER REVIEW)

## Status and Decision-Label Legend
- **Status:** `DRAFT — PHASE 7 STEP 2 ONLY`. Planning and specification work; no backend implementation, dependency installation, frontend modification, engine modification, Phase 5 document edit, register update, or Git mutation. Awaiting owner review before Step 3.
- **Prepared from:** Phase 7 Step 1 inspection report; `docs/phase-5/PHASE5_WEBSITE_ARCHITECTURE.md` (including §11 exact approved wording for `D-P5-01`–`D-P5-12`), `docs/phase-5/PHASE5_REST_API.md`, `docs/phase-5/PHASE5_MONGODB_DESIGN.md`, `docs/phase-5/PHASE5_UI_WIREFRAMES.md`, `docs/phase-5/PHASE5_COMPLETION.md`, `docs/phase-6/PHASE6_COMPLETION.md`, and read-only inspection of `frontend/` and `src/dep_risk/`.
- **Every specification below is explicitly labelled; where a row mixes approved policy with unresolved details, each sub-item is labelled separately:**
  - `ALREADY APPROVED` — directly established by approved Phase 5 decisions `D-P5-01`–`D-P5-12`, approved Phase 5 design text, or subsequent explicit owner approval (Decisions 1, 2, 3 and 4 in §11); must be preserved verbatim in intent.
  - `PROPOSED — OWNER APPROVAL REQUIRED` — a concrete schema, field name, endpoint detail, parameter, or policy not resolved by approved decisions; must not be treated as approved before owner sign-off.
  - `TECHNICAL DETAIL — PENDING VALIDATION` — an implementation-level detail required to build/test the system, explicitly marked for later technical validation rather than invented as approved policy.
  - Decisions 1, 2, 3 and 4 in §11 also carry the explicit status `OWNER APPROVED`; their approved security, schema and balanced rate-limiting requirements are `ALREADY APPROVED` here, while unresolved provider-specific email configuration, session-list/revocation endpoints, trusted-proxy configuration and auth/session/CSRF/rate-limit implementation details remain `PROPOSED — OWNER APPROVAL REQUIRED` or `TECHNICAL DETAIL — PENDING VALIDATION`.

---

## 1. Purpose and Scope
- **Purpose:** resolve and document the technical specifications required before Phase 7 Step 3 backend implementation, leaving approval-required choices explicit rather than guessing. `ALREADY APPROVED` (Step 2 authorization).
- **In scope:** precise Pydantic-compatible API contracts; authentication/session/CSRF design; MongoDB collection/index/ownership/idempotency/job schemas; immutable artifact store interface; durable worker lifecycle; exact `src/dep_risk` S1→S5 orchestration; security headers, error mapping, upload validation, audit integrity, trusted proxy, secrets/TLS/egress/backup requirements; frontend contract reconciliation; outstanding owner decisions; implementation dependencies; step-by-step blueprint. `ALREADY APPROVED` (Step 2 objectives).
- **Out of scope / prohibited:** backend code creation; dependency installation; frontend code changes; `src/dep_risk/` changes; Phase 5 document edits; `docs/PHASE_COMPLETION_REGISTER.md` edits; staging, commit, push, reset, rebase, clean, stash or discard; starting Step 3. `ALREADY APPROVED` (Step 2 strict restrictions).
- **Source of truth:** approved Phase 5 REST API design (`docs/phase-5/PHASE5_REST_API.md`), MongoDB design (`PHASE5_MONGODB_DESIGN.md`), architecture (`PHASE5_WEBSITE_ARCHITECTURE.md`), wireframes (`PHASE5_UI_WIREFRAMES.md`), and §11 exact approved decision wording. `ALREADY APPROVED`.
- **Research integrity rule:** all scoring, ranking, tie-breakers, SA1–SA10 variants, RQ1–RQ3 helpers, constants, eligibility, severity rules and experiment definitions come verbatim from `src/dep_risk`; no field is added to the API contract merely to make frontend integration easier. `ALREADY APPROVED` (Track B boundary, `PHASE5_WEBSITE_ARCHITECTURE.md` §2, §6).

---

## 2. Existing Approved Architecture
- **Branch / HEAD at Step 2 start:** `main` / `aae7e7313fefcaf4e737b7410ab09bc359033494` (`aae7e73`). Phase 0–6 `COMPLETED`; Phase 7 Step 1 `COMPLETED`; Step 2 authorized; Step 3 not started. `ALREADY APPROVED` (owner status).
- **Approved stack:** Frontend React + TypeScript + Vite + Tailwind CSS + Recharts + npm; Backend Python + FastAPI + Uvicorn + Pydantic v2; Database MongoDB + PyMongo; `/api/v1` REST JSON; dark cybersecurity dashboard for developers and researchers. `ALREADY APPROVED` (owner stack decision; `PHASE5_WEBSITE_ARCHITECTURE.md` §Status).
- **Track B boundary:** dashboards and website are outside the core research engine scope; supplementary interface reusing existing S0–S5 `src/dep_risk` without changing methodology, formulas, constants, tie-breakers, SA1–SA10, or RQ1–RQ3. `ALREADY APPROVED` (`PHASE1_FINAL_RESEARCH_DESIGN.md:38-44`, `PHASE5_WEBSITE_ARCHITECTURE.md` §Status, §6).
- **Engine dependency boundary:** `pyproject.toml` `dependencies = []`; `src/dep_risk` is stdlib-only; website dependencies belong only to the website layer and require separate install approval. `ALREADY APPROVED` (`PHASE5_WEBSITE_ARCHITECTURE.md` §2, §6).
- **Current repository layout:**
  - `frontend/` — Phase 6 React app, typed API layer, route guards, mock data, unit/component/a11y tests. `ALREADY APPROVED` (Phase 6 completed).
  - `src/dep_risk/` — verified stdlib engine modules (`input_validation`, `dependency_parser`, `osv_enrichment`, `osv_client`, `osv_models`, `openssf_enrichment`, `openssf_client`, `finding_builder`, `finding_models`, `severity_parser`, `scoring`, `sensitivity`, `evaluation`, `pipeline`, `constants`). `ALREADY APPROVED`.
  - `tests/` — 11 Python test modules; historical baseline `545 passed, 1 skipped` at commit `47b0ac6` (skip `tests/test_openssf_enrichment.py:1096`, Windows symlink privilege `WinError 1314`). `ALREADY APPROVED` (historical evidence; not rerun in Step 2).
  - `evaluation/` — dataset, ground-truth CSVs/JSON/Markdown; never a website runtime filesystem source and never displayed as final truth. `ALREADY APPROVED` (FR-10, `PHASE5_MONGODB_DESIGN.md` §5).
  - `docs/phase-5/` — four design docs plus `PHASE5_COMPLETION.md`; `docs/phase-6/PHASE6_COMPLETION.md`. `ALREADY APPROVED`.
- **Approved decision register summary (exact wording in `PHASE5_WEBSITE_ARCHITECTURE.md` §11):** `ALREADY APPROVED` for every row below; remaining sub-items are explicitly labelled where not resolved:
  - `D-P5-01` Option B — MongoDB server-side sessions; opaque hashed token in `HttpOnly`/`Secure`/`SameSite=Strict` cookie; CSRF on state-changing cookie-authenticated requests; no JWT, bearer, refresh or browser-storage tokens.
  - `D-P5-02` Option A + owner-assignment-history clarification — owner-only fixed `read_only` assignments, explicit revocation effective next protected request, owner active+revoked history for own projects, researcher own active-only self-view, `Cache-Control: no-store`, fresh authz per artifact download, no cross-owner leaks.
  - `D-P5-03` — `Idempotency-Key` scoped `(owner_id, route, key)`, configurable default 24h TTL, canonical normalized request hash with bounded allowlist, upload hash dedup first, `409 IDEMPOTENCY_CONFLICT` on differing payload without running engine.
  - `D-P5-04` — dedicated local immutable SHA-256-addressed artifact store outside web root; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB; fresh authz + SHA-256 verification + safe headers before download; user-facing deletion must not rewrite/invalidate immutable research snapshots or append-only audit logs.
  - `D-P5-05` — Argon2id ≥12 chars; 15-min single-use hash-only reset tokens; non-enumerating reset responses; authenticated password change with CSRF invalidates all sessions including current; 30-min idle and 7-day absolute server-side session checks; session-bound and reset-flow-bound CSRF; expired/consumed/revoked credentials rejected before TTL cleanup.
  - `D-P5-06` — `OSF_UNSAFE_ARCHIVE_PATH` → `502`, `OSF_UNSAFE_LOCAL_PATH` → `503`, `OSF_FILE_CHANGED_DURING_SCAN` → `503`; never `409`/`400`/`422`; preserve `completed_with_errors`/partial behavior and repeated sanitized alerts without echoing raw paths.
  - `D-P5-07` — MongoDB atomic sliding-window counters per IP/account; recommended defaults 10 failed/account and 30/IP per 15 min → fixed 15-min lockout; no permanent lockout; generic `429`.
  - `D-P5-08` Option A — append-only hash-chained audit logs, 365-day default retention with owner-approved incident hold; owner own projects/account, researcher own permitted events, administrator metadata-only fields; no credentials or raw package contents logged; HMAC-SHA-256 rotating `ip_hash`.
  - `D-P5-09` — dedicated worker polling MongoDB-backed durable queue with lease/heartbeat/stale recovery; `queued → running → completed | failed | partial`; no engine execution on FastAPI event loop.
  - `D-P5-10` Option A — hardened single-host/container, TLS, encryption at rest, env/secret-manager secrets, least-privilege MongoDB user; default-deny egress strictly OSV API + pinned `ossf/malicious-packages` codeload; metadata-only admin maintenance with no break-glass raw data or assignment grants; TTL cleanup background-only.
  - `D-P5-11` — website-only lexical duplicate-JSON-key pre-check before `validate_project_inputs`, API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload hash dedup/idempotency; `src/dep_risk` unchanged.
  - `D-P5-12` — documentation consolidation approach; exact approved wording preserved; stale status references corrected; Phase 5 report prepared from template; register update only by explicit owner authorization.

---

## 3. API Contracts
All schemas below are Pydantic v2 compatible. Fields not established by approved Phase 5 text are explicitly marked; no frontend convenience field is adopted without approval.

### 3.1 Common Conventions and Error Envelope
| Item | Specification | Label |
|---|---|---|
| Base path / media type | `/api/v1`; `application/json`; OpenAPI 3.1 generated from FastAPI + Pydantic v2. | `ALREADY APPROVED` |
| Identifiers | `project_id`, `upload_id` as ObjectId strings; `assessment_id` as UUID string; Mongo `_id` never exposed where `assessment_id`/UUID is used. | `ALREADY APPROVED` |
| Timestamps | UTC ISO-8601 strings in API responses; UTC `datetime` in MongoDB. | `ALREADY APPROVED` |
| Pagination | `limit` default 50, max 200; `cursor`/`offset`, `sort`, `filter`; max response size enforced. | `ALREADY APPROVED` |
| Response envelope for collections | Bare array vs `{items, total, limit, offset, cursor, next_cursor}`; must be fixed consistently for all list endpoints. Frontend `asArray` currently accepts both but does not define the contract. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Error envelope | `{"code": "...", "message": "...", "details": {...}, "request_id": "..."}`; safe engine codes in `details` only when sanitized; redact passwords, reset tokens, session tokens, CSRF tokens, cookie values and other secrets from validation errors, responses and logs; duplicate-email and invalid-reset-token errors enumeration-safe; approved generic authentication and rate-limit errors preserved. | `ALREADY APPROVED` (Decision 3 validation redaction requirement) |
| Cache control | `Cache-Control: no-store` on all auth responses (including `/auth/me`) and authenticated project, assessment, comparison and artifact responses; shared sensitive response caching prohibited. | `ALREADY APPROVED` (Decision 3 adds `/auth/me` and all auth responses) |
| Idempotency header | `Idempotency-Key` on `POST /projects/{project_id}/uploads` and `POST /projects/{project_id}/assessments`. | `ALREADY APPROVED` |
| CSRF header transport | Approved hardened CSRF-C: frontend echoes non-`HttpOnly` `__Host-` CSRF cookie value in `X-CSRF-Token` on protected state-changing requests (§3.4). Exact cookie name and lifecycle details pending. | Approved policy `ALREADY APPROVED` (Decision 2); exact implementation details `TECHNICAL DETAIL — PENDING VALIDATION` |

### 3.2 Registration, Login and Current User
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /auth/register` | `email: EmailStr` (unique lowercase in `users`), `password: str` (≥12 chars Argon2id), `display_name?: str`; role forced to `developer` server-side; no role in request; hardened CSRF-C token required. | `201`; `User` body schema below; does not establish a session; user logs in separately. | `403`, `409`, `429` | Endpoint/status/role/password rule, no auto-login, enumeration-safe `409`, hardened CSRF-C, `201` `User` response and approved registration rate limits (§4.4, Decision 4) `ALREADY APPROVED` (Decisions 2–4); exact registration limit values within approved ranges, `display_name` optionality/length and email-verification details `TECHNICAL DETAIL — PENDING VALIDATION` |
| `POST /auth/login` | `email: EmailStr`, `password: str`; hardened CSRF-C token required. | `200`; `User` body schema below; rotates session, sets approved `__Host-`-prefixed `HttpOnly`/`Secure`/`SameSite=Strict`/`Path=/` session cookie with no `Domain`, and rotates/rebinds hardened CSRF-C cookie; clears the account failure counter after successful login. | `401`, `403`, `429` | Cookie/CSRF/status/exact payload, `User` response, session-cookie policy and approved login rate limits/Option A enumeration-safe `429` (§4.4, Decision 4) `ALREADY APPROVED` (D-P5-01/D-P5-05, Decisions 2–4); exact cookie name and CSRF/token/rate-limit implementation details `TECHNICAL DETAIL — PENDING VALIDATION` |
| `GET /auth/me` | none. | `200`; `User` body schema below; `Cache-Control: no-store`. | `401` generic | Endpoint/status/exact `User` response and `no-store` `ALREADY APPROVED` (Decision 3) |
| `POST /auth/logout` | none; hardened CSRF-C required. | `204`; revokes server-side session. | `401`, `403` | `ALREADY APPROVED` (Decision 2) |

- **`User` response schema (approved allowlist, Decision 3):** `id: str`, `email: EmailStr`, `role: Literal["developer","researcher","admin"]`, `display_name: str | None`. `ALREADY APPROVED` (public `id` only, never Mongo `_id`; never password hashes, session tokens, CSRF hashes, IP hashes, raw IP or internal security fields; explicitly nullable `display_name` must be consistent in backend and frontend contracts; frontend reconciliation in §10).
- Registration creates only `developer` accounts; `researcher` and `admin` roles are provisioned through authorized operational processes, not self-registration. `ALREADY APPROVED` (`PHASE5_REST_API.md` §2 "Create developer account"; admin metadata-only boundary under D-P5-10).
- No JWT, bearer token, refresh token, `/auth/refresh`, or token in JavaScript/localStorage. `ALREADY APPROVED`.

### 3.3 Password Reset, Password Change and Sessions
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /auth/password-reset` | `email: EmailStr`; hardened CSRF-C token required. | `202`; intentionally generic confirmation regardless of account existence; sends email only to the registered address; no distinguishable response wording. | `403`, `429` generic | Approved D-P5-05 policy, generic `202`, approved email delivery (§3.3), hardened CSRF-C (Decision 2), enumeration-safe confirmation, exact payload and approved reset-initiation rate limits (§4.4, Decision 4) `ALREADY APPROVED` (Decisions 3–4); exact generic `202` body and exact limit values within approved ranges `TECHNICAL DETAIL — PENDING VALIDATION`; provider-specific configuration `PROPOSED — OWNER APPROVAL REQUIRED` |
| `POST /auth/password-reset/confirm` | `token: str`, `new_password: str` (≥12 chars), plus separate reset-flow-bound CSRF artifact (distinct from the session CSRF token and raw password-reset token). | `200`; intentionally generic confirmation regardless of reset-token validity; consumes token and invalidates all active sessions; no distinguishable account-existence or token-validity wording. | `400`, `401`, `403`, `429` generic enumeration-safe | Approved D-P5-05 policy/status, Decision 2 reset-flow-bound CSRF requirement, generic `200`, exact payload and approved reset-confirmation rate limits (§4.4, Decision 4) `ALREADY APPROVED` (Decisions 2–4); exact generic `200` body, exact limit values within approved ranges and reset-flow CSRF transport/implementation `PROPOSED — OWNER APPROVAL REQUIRED` / `TECHNICAL DETAIL — PENDING VALIDATION` |
| `POST /auth/change-password` | `current_password`, `new_password` (≥12 chars); authenticated + hardened CSRF-C. | `200`; generic success response; revokes all active sessions including current, requiring fresh authentication. | `401`, `403`, `429` | Approved D-P5-05 policy/status, generic `200`, full session revocation and exact payload `ALREADY APPROVED` (Decisions 2–3); exact generic `200` body `TECHNICAL DETAIL — PENDING VALIDATION` |
| `GET /auth/sessions` | none. | `200`; caller's own active sessions. | `401` | Listed as proposed in REST §2; explicitly outside Decision 3 scope; `PROPOSED — OWNER APPROVAL REQUIRED` (endpoint approval requires separate review) |
| `DELETE /auth/sessions/{session_id}` | none; hardened CSRF-C required. | `204`; revokes one of caller's own sessions. | `401`, `403`, `404` | Listed as proposed in REST §2; explicitly outside Decision 3 scope; `PROPOSED — OWNER APPROVAL REQUIRED` (endpoint approval requires separate review) |

- **Session view schema (`SessionView` — approved allowlist, Decision 3):** `id`, `created_at`, `last_seen_at`, `expires_at`, `user_agent`; do not expose `ip_hash` to users; never raw session token or raw IP. `ALREADY APPROVED` (Decision 3 approved fields; no-raw-token/no-raw-IP rule `ALREADY APPROVED`); `GET /auth/sessions` and `DELETE /auth/sessions/{session_id}` are outside Decision 3 scope and require separate review.
- **Approved authentication payload and response schemas (Decision 3 — `OWNER APPROVED`):** `User` and `SessionView` allowlists; `__Host-`-prefixed `HttpOnly`/`Secure`/`SameSite=Strict`/`Path=/` session cookie with no `Domain` while preserving the separate Decision 2 CSRF cookie policy; request/response schemas for registration (no auto-login, `201` `User`, login separately), login, `/auth/me`, password reset (generic `202` initiation, generic `200` confirmation, no distinguishable account-existence or token-validity wording) and password change (`current_password`, `new_password`, generic `200`, revoke all active sessions including current) per §3.2–§3.3; hardened CSRF-C integration; validation/error redaction of passwords, reset tokens, session tokens, CSRF tokens and other secrets from validation errors and logs with enumeration-safe duplicate-email/invalid-reset-token errors; `Cache-Control: no-store` on all authentication responses including `GET /auth/me`. `ALREADY APPROVED`.
- **Preserved unresolved technical details (outside Decision 3 scope or pending validation):** exact generic `202`/`200` response bodies; exact session cookie name and `Max-Age`/`Expires` handling; Argon2id parameters; token entropy, encoding and hashing; exact rate-limit values within the Decision 4 approved ranges and trusted-proxy handling; detailed CSRF lifecycle and reset-flow CSRF artifact transport; frontend `display_name` null-handling reconciliation. `PROPOSED — OWNER APPROVAL REQUIRED` / `TECHNICAL DETAIL — PENDING VALIDATION`; session-list and session-revocation endpoints require separate review.
- **Approved password-reset delivery policy (Decision 1 — EMAIL APPROVED):** `ALREADY APPROVED`.
  1. Send password-reset emails only to the registered email address associated with the account.
  2. Generate cryptographically secure, unpredictable reset tokens.
  3. Store only a secure hash of each reset token; never store the raw token.
  4. Reset tokens expire after 15 minutes and can be used only once.
  5. Reject expired, consumed and revoked tokens before background TTL cleanup.
  6. Return a generic HTTP `202` response regardless of whether the email address belongs to an account.
  7. Use HTTPS reset links with a fixed, trusted application URL; never construct reset links from untrusted `Host` headers.
  8. Never log raw reset tokens, complete reset URLs or sensitive email contents.
  9. Apply rate limits to reset requests and token confirmation.
  10. Use authenticated email delivery over TLS.
  11. Store email-provider credentials in environment variables or an approved secret manager, never in source code.
- **Pending provider-specific email configuration:** `PROPOSED — OWNER APPROVAL REQUIRED`. Do not select or invent email provider; SMTP versus HTTPS API; sender email address or domain; provider credentials/configuration; outbound network allowlist entries; delivery-failure handling and monitoring configuration. These require later technical configuration and approval.
- **Egress boundary:** approved email delivery must not silently bypass the D-P5-10 default-deny egress policy; any outbound email destination requires a separate explicitly approved allowlist entry before implementation. `ALREADY APPROVED` (D-P5-10 policy) / provider-specific allowlist `PROPOSED — OWNER APPROVAL REQUIRED`.

### 3.4 CSRF Bootstrap and Validation
- **Approved policy (Decision 2 — hardened CSRF-C):** `OWNER APPROVED` / `ALREADY APPROVED`.
  1. Use a `__Host-` prefixed CSRF cookie with `Secure`, `SameSite=Strict`, `Path=/`, and no `Domain` attribute.
  2. The CSRF cookie must be non-`HttpOnly` so frontend JavaScript can read it.
  3. The frontend must echo its value in the `X-CSRF-Token` header.
  4. The backend must validate the token using server-side session/pre-auth context binding.
  5. Plain double-submit cookie comparison without server-side binding is prohibited.
  6. CSRF protection applies to `POST /auth/register`, `POST /auth/login`, `POST /auth/password-reset`, and all authenticated state-changing requests.
  7. Rotate or rebind CSRF tokens when authentication state changes.
  8. Password-reset confirmation must use a separate reset-flow-bound CSRF artifact, distinct from the session CSRF token and raw password-reset token.
  9. Never log CSRF tokens.
  10. Invalid CSRF validation returns `403 CSRF_TOKEN_INVALID`.
- **Unresolved technical details:** `PROPOSED — OWNER APPROVAL REQUIRED` / `TECHNICAL DETAIL — PENDING VALIDATION`. Token entropy, encoding, generation and comparison mechanics; exact CSRF cookie name; session/pre-auth context storage schema, TTL and lifecycle; rotation/rebinding mechanics and multi-tab behavior; exact reset-flow-bound CSRF artifact generation, delivery, binding to the reset transaction and validation; exact pre-auth CSRF bootstrap endpoint/safe-request behavior. No provider or deployment configuration is invented here.
- Frontend `client.ts` currently sends `X-CSRF-Token` only when `getCsrfToken()` returns a value; `setCsrfToken` is never called, and `register`, `login`, `requestPasswordReset` and `confirmPasswordReset` set `csrf: false` in `auth.ts`. Reconciliation required after approved schemas; no frontend edits in Step 2. `TECHNICAL DETAIL — PENDING VALIDATION` (reconciled in §10).

### 3.5 Projects
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `GET /projects` | `limit`, `cursor`/`offset`, `sort`, `filter` approved; exact filter keys proposed. | `200`; owned projects + projects with active researcher assignments. | — | Authorization/status `ALREADY APPROVED`; response envelope/filter keys `PROPOSED — OWNER APPROVAL REQUIRED` |
| `POST /projects` | `name: str`, `description: str | None`, `tags: list[str]`; `owner_id` derived from session, never client-supplied. | `201`; `Project` schema below. | `403`, `409` | Endpoint/status/owner-only `ALREADY APPROVED`; exact fields `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /projects/{project_id}` | none. | `200`; `Project` schema below. | `404` | Authorization/status `ALREADY APPROVED`; exact fields `PROPOSED — OWNER APPROVAL REQUIRED` |
| `PATCH /projects/{project_id}` | partial `name`, `description`, `tags`; owner only; CSRF required. | `200`; `Project` schema below. | `403`, `404` | Endpoint/status/owner-only/CSRF `ALREADY APPROVED`; exact fields `PROPOSED — OWNER APPROVAL REQUIRED` |
| `DELETE /projects/{project_id}` | none; owner only; CSRF required. | `204`; soft delete (`deleted_at`), preserving immutable research snapshots and append-only audit records. | `403`, `404` | `ALREADY APPROVED` |

- **`Project` response schema (candidate):** `id: str`, `name: str`, `description: str | None`, `tags: list[str]`, `created_at`, `updated_at`, `deleted_at: datetime | None`. `PROPOSED — OWNER APPROVAL REQUIRED` (derived from `PHASE5_MONGODB_DESIGN.md` `projects`; soft delete ALREADY APPROVED).
- Out-of-scope/other-owner project requests return `404`, never `403` existence leaks. `ALREADY APPROVED`.

### 3.6 Project Assignments and Revocation
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /projects/{project_id}/assignments` | `researcher_id: str`, `audit_note: str | None`; `scope` fixed to `"read_only"`; no expiry field; owner only; CSRF required. | `201`; `Assignment` schema below. | `403`, `409` | Approved D-P5-02 Option A policy/status `ALREADY APPROVED`; exact field names `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /projects/{project_id}/assignments` | optional `status: Literal["active","revoked"] | None`, pagination; owner only. | `200`; active and revoked assignments for owned project. | `403`, `404` | Approved owner history visibility `ALREADY APPROVED`; exact path/payload/response fields `PROPOSED — OWNER APPROVAL REQUIRED` (`PHASE5_REST_API.md` §2/§7) |
| `DELETE /projects/{project_id}/assignments?researcher_id={researcher_id}` | required `researcher_id` query parameter; owner only; CSRF required. | `204`; sets `revoked_at`; effective on next protected request without ending researcher's login session. | `403`, `404` | Approved D-P5-02 policy/status/query parameter `ALREADY APPROVED`; exact response `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /assignments/me` | none. | `200`; only authenticated researcher's own active assignments; excludes other researchers and revoked assignments. | `401` | Approved researcher active-only self-view `ALREADY APPROVED`; exact path/payload/response fields `PROPOSED — OWNER APPROVAL REQUIRED` |

- **`Assignment` response schema (candidate):** `id: str`, `project_id: str`, `owner_id: str`, `researcher_id: str`, `scope: Literal["read_only"]`, `granted_by: str`, `granted_at`, `revoked_at: datetime | None`, `audit_note: str | None`. `PROPOSED — OWNER APPROVAL REQUIRED` (derived from `PHASE5_MONGODB_DESIGN.md` `project_assignments`).
- No administrator grant path; no escalation to developer write permissions; every assignment-history request verifies project ownership against MongoDB. `ALREADY APPROVED`.

### 3.7 Upload Requests and Responses
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /projects/{project_id}/uploads` | `multipart/form-data` containing exactly `package.json` and `package-lock.json` UTF-8 JSON text; CSRF + `Idempotency-Key` required; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB. | `201`; `UploadRecord` below. | `400`, `403`, `409`, `413`, `422` | Endpoint/status/limits/CSRF/idempotency/duplicate-key pre-check `ALREADY APPROVED`; **exact multipart field names/payload schema** `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /uploads/{upload_id}` | none. | `200`; `UploadRecord` metadata/validation summary. | `404` | Endpoint/status `ALREADY APPROVED`; exact response fields `PROPOSED — OWNER APPROVAL REQUIRED` |

- **`UploadRecord` response schema (candidate):** `id: str`, `project_id: str`, `package_json_sha256: str`, `package_lock_sha256: str`, `lockfile_version: Literal[2,3]`, `size_bytes: int`, `uploaded_at`, `validation_summary: dict`, `artifact_refs: dict` (internal keys only, never raw filesystem paths). `PROPOSED — OWNER APPROVAL REQUIRED`.
- Reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks, path traversal and non-regular content; no extraction, npm command, installation, execution or automatic remediation. `ALREADY APPROVED`.
- Website-only lexical duplicate-JSON-key pre-check runs before `validate_project_inputs` and returns API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload hash deduplication and idempotency checks; `src/dep_risk/input_validation.py` unchanged. `ALREADY APPROVED` (D-P5-11); parser carve-out and exact lexical pre-check implementation `TECHNICAL DETAIL — PENDING VALIDATION`.
- Duplicate `(project_id, package_json_sha256, package_lock_sha256)` returns existing upload. `ALREADY APPROVED`.

### 3.8 Assessment Creation and Status
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /projects/{project_id}/assessments` | owner only; CSRF + `Idempotency-Key` required; must reference an existing upload; exact orchestration allowlist fields pending. | `202`; `AssessmentSummary` with `status: "queued"`. | `400`, `403`, `409`, `422`, `429` | Endpoint/status/authorization/CSRF/idempotency `ALREADY APPROVED`; **exact request payload fields and allowlist** `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /assessments/{assessment_id}` | none. | `200`; metadata, `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, `size_class`, bounded projections, authorized artifact link when oversized. | `404` | Endpoint/status/artifact metadata fields `ALREADY APPROVED`; exact response envelope `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /assessments/{assessment_id}/status` | none. | `200`; lightweight job status `queued | running | completed | failed | partial`. | `404` | Endpoint/status/state set `ALREADY APPROVED`; exact response shape `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /projects/{project_id}/assessments` | approved pagination; exact filter keys pending. | `200`; assessment history. | `404` | Endpoint/status `ALREADY APPROVED`; exact response envelope `PROPOSED — OWNER APPROVAL REQUIRED` |

- **Assessment creation request (candidate only):** `upload_id: str`, `run_sensitivity: bool = True`, plus any explicitly approved bounded orchestration parameters (OSV/OpenSSF cache policy, `assessment_timestamp`, `snapshot_ref`) from a documented allowlist. `PROPOSED — OWNER APPROVAL REQUIRED` (D-P5-03 requires explicit bounded allowlist; frontend live start is blocked until approved).
- **`AssessmentSummary` response schema (candidate):** `assessment_id: str`, `project_id: str`, `upload_id: str`, `status`, `created_at`, `started_at | None`, `finished_at | None`, `engine_version`, `assessment_timestamp`, `cache_policy`, `snapshot_ref`, `result_ref | None`, `result_sha256 | None`, `result_bytes | None`, `result_media_type | None`, `size_class`, `error_code | None`, `error_message | None`, `projections: dict`, `artifact_link: str | None`. `PROPOSED — OWNER APPROVAL REQUIRED` (fields derived from `PHASE5_MONGODB_DESIGN.md` `assessments` and `PHASE5_REST_API.md` §8).
- Assessments are append-only; retries on completed assessments create a new assessment document. `ALREADY APPROVED`.

### 3.9 Findings, Scores and Sensitivity
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `GET /assessments/{assessment_id}/findings` | `approach: Literal["A","B","C"]` (frontend sends `?approach=`); approved pagination/filter intent; exact `tier`, `package_path`, search parameter names pending. | `200`; paginated/filterable findings including `unranked_or_excluded` entries; exact engine fields preserved verbatim. | `404` | Endpoint/status/approach/null preservation `ALREADY APPROVED`; exact query params and envelope `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /assessments/{assessment_id}/scores` | none. | `200`; A/B/C score distributions, tier counts, rankings, `unranked_or_excluded`. | `404` | Endpoint/status `ALREADY APPROVED`; exact response field names `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /assessments/{assessment_id}/sensitivity` | none. | `200`; SA1–SA10 15 variant configurations and metrics from `compare_rankings`. | `404` | Endpoint/status `ALREADY APPROVED`; exact response envelope `PROPOSED — OWNER APPROVAL REQUIRED` |

- **Verbatim preservation required:** nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, `score: float | null` (including `score_a/b/c` and breakdown fields where upstream is unavailable), `unranked_or_excluded`, `overall_*_status`, `severity_status`, `evidence_status`, `missing_severity_vuln_ids`, `severity_placeholder_applied`, `saturation`, `pre_cap_scores`, `capped_scores`, `warnings`, `explanation`, `verified_vulnerability_count`. `ALREADY APPROVED`.
- Never convert `null` to `0` or an artificial rank such as `i + 1`; never compute scores/ranks client-side; keep `unknown`, `not_found_in_snapshot`, and confirmed findings distinct. `ALREADY APPROVED`.

### 3.10 Assessment Comparison
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `POST /assessments/compare` | two completed assessment identifiers; CSRF required; server authorizes **both** project IDs against MongoDB; researcher limited to same-owner active-authorized projects; no cross-owner existence leaks. | `200`; rank shifts, tier changes, new/resolved findings, retention metrics derived from `compare_rankings`. | `400`, `404` | Endpoint/status/authorization/CSRF/diff intent `ALREADY APPROVED`; **exact request payload field names and response schema** `PROPOSED — OWNER APPROVAL REQUIRED` |

- Candidate payloads (none selected): `{"assessment_a_id": "...", "assessment_b_id": "..."}` or `{"assessment_ids": ["...", "..."]}`. `PROPOSED — OWNER APPROVAL REQUIRED` (frontend `HistoryPage.tsx` live compare blocked until approved).
- Compare output must not recompute scores or rankings; use only engine outputs and `compare_rankings` metrics. `ALREADY APPROVED`.

### 3.11 Reports and Artifact Downloads
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `GET /assessments/{assessment_id}/report` | fresh owner/active-assignment authz on every request; optional `kind` selector pending. | `200`; bounded stream of exact engine JSON artifact or generated report artifact; ≤ 100 MB; SHA-256 verified before download; `Cache-Control: no-store`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`. | `404` | Endpoint/status/safety headers/limit/authz/hash verification `ALREADY APPROVED`; `?kind=` values and readable-report format `PROPOSED — OWNER APPROVAL REQUIRED` |

- Raw artifact filesystem paths are never exposed; clients receive only authorized endpoint URLs or opaque internal `artifact_ref` metadata. `ALREADY APPROVED`.
- Report generation template/content for the "human-readable report" (FR-9) remains `PROPOSED — OWNER APPROVAL REQUIRED`; exact engine JSON download is the canonical artifact. `ALREADY APPROVED`.

### 3.12 Research Overview and Audit Logs
| Method / Path | Request schema | Success response | Errors | Label |
|---|---|---|---|---|
| `GET /research/overview` | none; curated read-only researcher view from MongoDB `research_overview`. | `200`; curated E3/E4 preparation counts/status and future Phase 10 RQ/SA results with `provenance_label` and `as_of`; no direct `evaluation/` access; verification evidence never shown as final truth. | `403` | Endpoint/status/content boundary `ALREADY APPROVED`; exact response schema and curation process `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /audit-logs` | approved pagination; exact filters pending. | `200`; caller's permitted events only (owner own projects/account, researcher own permitted events, administrator metadata-only operational fields). | `401`, `403` | Endpoint/status/visibility `ALREADY APPROVED`; exact query params, response schema and admin metadata boundaries `PROPOSED — OWNER APPROVAL REQUIRED` |
| `GET /research/experiments` | deferred until Phase 10. | Not implemented in Phase 7. | — | `ALREADY APPROVED` (REST §2) |

### 3.13 Error Status Mapping
| Status | Codes / Condition | Label |
|---|---|---|
| `400` | `S5_S1_INVALID`, `S5_S2_INVALID`, `S5_S3_INVALID`, `S5_S4_INVALID` (fail-closed pipeline input errors). | `ALREADY APPROVED` |
| `401` | Generic unauthenticated response; no account/resource enumeration. | `ALREADY APPROVED` |
| `403` | Explicit role/CSRF denial (`CSRF_TOKEN_INVALID`, web-layer code). | `ALREADY APPROVED` |
| `404` | Unknown or out-of-scope resource, including missing active assignment; no cross-owner existence leak. | `ALREADY APPROVED` |
| `409` | Verified `FindingAlignmentError` (`S5_PARSE_INPUT_INVALID`, `S5_ENRICHMENT_INPUT_INVALID`, `S5_AMBIGUOUS_ALIGNMENT`, `S5_MISSING_ALIGNMENT`, `S5_CONFLICTING_ALIGNMENT`) or `IDEMPOTENCY_CONFLICT` (web-layer code). CL-5 warnings `S5_VERIFIED_AFFECTED_DETAIL_INCONSISTENT` and `S5_VERIFIED_AFFECTED_DETAIL_UNAVAILABLE` are **never** `409`. | `ALREADY APPROVED` |
| `413` | Upload too large. | `ALREADY APPROVED` |
| `422` | Schema/snapshot validation and API-only `UPLOAD_DUPLICATE_JSON_KEY`; **except** the three D-P5-06 OpenSSF codes. | `ALREADY APPROVED` |
| `429` | Uniform generic rate-limit/lockout response; no account existence disclosure (Decision 4 Option A). | `ALREADY APPROVED` (D-P5-07, Decision 4) |
| `502` | `OSF_UNSAFE_ARCHIVE_PATH`; other upstream HTTP/network failures as appropriate. | `ALREADY APPROVED` (D-P5-06 exact code) / upstream mapping `PROPOSED — OWNER APPROVAL REQUIRED` where not enumerated |
| `503` | `OSF_UNSAFE_LOCAL_PATH`, `OSF_FILE_CHANGED_DURING_SCAN`; other upstream failures as appropriate. | `ALREADY APPROVED` (D-P5-06 exact codes) / upstream mapping `PROPOSED — OWNER APPROVAL REQUIRED` where not enumerated |
| `500` | Unexpected error with generic message; no secrets or raw paths echoed. | `ALREADY APPROVED` |
| Sanitized `422` unsafe input | `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_ARCHIVE_TOO_LARGE`, `OSF_INDEX_TOO_LARGE`, `OSF_INVALID_JSON`. | `ALREADY APPROVED` (proposed status policy in REST §3/§7) |
| Other verified upstream identifiers | `OSF_HTTP_ERROR`, `OSF_NETWORK_ERROR`, `OSV_HTTP_ERROR`, `OSV_PAYLOAD_TOO_LARGE`, `OSV_NETWORK_ERROR`, `OSV_INVALID_JSON`, `OSV_INVALID_RESPONSE`, `OSV_OFFLINE_CACHE_MISS` → `502/503` as appropriate. | `ALREADY APPROVED` (identifier list) / exact status per code `TECHNICAL DETAIL — PENDING VALIDATION` |

- D-P5-06 three-code mapping must preserve `completed_with_errors`/partial results in `openssf_enrichment.py:294-307` and emit repeated sanitized alerts without echoing raw archive members, internal paths or local filesystem paths. `ALREADY APPROVED`.

---

## 4. Authentication and CSRF
### 4.1 Server-Side Session Lifecycle
| Item | Specification | Label |
|---|---|---|
| Session store | MongoDB `sessions`; opaque token stored only as `token_hash` (SHA-256); no JWT, refresh token, bearer token or browser-storage token. | `ALREADY APPROVED` |
| Cookie attributes | `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain` attribute; separate Decision 2 CSRF cookie policy preserved. | `ALREADY APPROVED` (Decision 3 session-cookie policy) |
| Cookie name / lifetime | Exact cookie name and `Max-Age`/`Expires` handling; same-origin `/api/v1` default assumed by frontend `VITE_API_BASE_URL=""`. | `TECHNICAL DETAIL — PENDING VALIDATION` |
| Token generation | Cryptographically unpredictable opaque token from stdlib `secrets`, hashed before storage; exact byte length and encoding. | `TECHNICAL DETAIL — PENDING VALIDATION` |
| Rotation / fixation | Rotate session token on login and logout; session fixation protection; revoke server-side immediately. | `ALREADY APPROVED` |
| Idle / absolute expiry | 30-minute idle timeout and 7-day absolute lifetime distinguished in session data model, enforced server-side on every authenticated request; MongoDB TTL cleanup is background-only. | `ALREADY APPROVED` |
| Session metadata | `user_agent`, `ip_hash` (HMAC-SHA-256 rotating secret; internal only, never exposed in `SessionView`); `created_at`, `rotated_at`, `revoked_at`, `last_seen_at`. | `ALREADY APPROVED` (metadata principle and Decision 3 `ip_hash` non-exposure) / exact field names `PROPOSED — OWNER APPROVAL REQUIRED` |
| Revocation semantics | Password change and successful password reset invalidate all active sessions including current; assignment revocation does **not** terminate the researcher's login session. | `ALREADY APPROVED` |

### 4.2 Password Hashing and Password-Reset Token Lifecycle
| Item | Specification | Label |
|---|---|---|
| Password hashing | Argon2id only; minimum 12 characters; never stored or logged in plaintext; no external breached-password API. | `ALREADY APPROVED` |
| Argon2id parameters | Memory cost, time cost, parallelism, salt length and hash encoding. | `TECHNICAL DETAIL — PENDING VALIDATION` |
| Reset token | Cryptographically unpredictable; stored only as secure hash; 15-minute expiry; single-use; expired/consumed/revoked rejected even before TTL cleanup. | `ALREADY APPROVED` |
| Reset effects | Successful reset invalidates consumed token and all active sessions; initiation/confirmation responses never disclose account existence or reset-token validity through distinguishable wording. | `ALREADY APPROVED` (Decision 3) |
| Delivery channel | Approved email delivery to the registered account email address under §3.3; cryptographically secure single-use tokens stored only as secure hash with 15-minute expiry, generic `202`, HTTPS fixed trusted application URL, authenticated email delivery over TLS, rate limits on reset requests and confirmation, no raw token/complete reset URL/sensitive email-content logging, credentials in env vars or approved secret manager. Provider-specific configuration remains pending and must comply with D-P5-10 default-deny egress. | Approved policy `ALREADY APPROVED` (Decision 1); provider-specific configuration `PROPOSED — OWNER APPROVAL REQUIRED` |

### 4.3 CSRF Bootstrap and Validation
- Approved hardened CSRF-C (Decision 2, §3.4): `__Host-` prefixed non-`HttpOnly` CSRF cookie (`Secure`, `SameSite=Strict`, `Path=/`, no `Domain`), echoed by the frontend in `X-CSRF-Token`; CSRF applies to `POST /auth/register`, `POST /auth/login`, `POST /auth/password-reset` and all authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`). `ALREADY APPROVED`.
- Server-side validation must bind the presented token to session or pre-auth context; plain double-submit cookie comparison is prohibited. Rotate or rebind tokens when authentication state changes; fail closed with `403 CSRF_TOKEN_INVALID`; never log CSRF tokens. `ALREADY APPROVED` (policy) / exact comparison, storage, rotation and multi-tab details `TECHNICAL DETAIL — PENDING VALIDATION`.
- Unauthenticated `POST /auth/password-reset/confirm` requires a separate reset-flow-bound CSRF artifact distinct from the session CSRF token and raw password-reset token; exact mechanics remain `PROPOSED — OWNER APPROVAL REQUIRED` / `TECHNICAL DETAIL — PENDING VALIDATION`.
- Frontend `confirmPasswordReset` currently sets `csrf: false` in `frontend/src/api/auth.ts:31-33` and `setCsrfToken` is never called, which cannot satisfy the approved policy; see §10. `TECHNICAL DETAIL — PENDING VALIDATION`.

### 4.4 Rate Limiting and Lockout
- **Approved balanced rate-limiting policy (Decision 4 — `OWNER APPROVED` / `ALREADY APPROVED`):**
  1. **Login:** 10 failed attempts per normalized account/email within 15 minutes; 30 failed attempts per IP within 15 minutes; sliding-window enforcement; both limits enforced independently (OR semantics); fixed 15-minute temporary lockout; no permanent lockout; clear the account failure counter after successful login.
  2. **Enumeration protection (Option A approved):** account buckets are keyed by normalized email whether or not an account exists; uniform generic HTTP `429` responses that do not disclose account existence; preserves Decision 3 enumeration-safe errors and D-P5-07 generic `429`.
  3. **Registration:** 5–10 requests per IP within 15 minutes, plus an additional normalized-email-based cap; exact values within the approved range and the exact email cap are pending technical validation.
  4. **Password-reset initiation:** 3–5 requests per normalized email within 15 minutes; 10–20 requests per IP within 15 minutes; exact values within the approved ranges are pending technical validation.
  5. **Password-reset confirmation:** 5–10 invalid attempts per IP and per reset token within 15 minutes; exact values within the approved range are pending technical validation.
  6. **Storage and boundaries:** MongoDB-backed atomic sliding-window counters per IP and per normalized email/account under D-P5-07; MongoDB TTL cleanup is background-only under D-P5-10 and never an authorization or credential-expiry mechanism; approved validation/error redaction (Decision 3) and generic `401`/`429` responses apply to all rate-limited and locked-out requests.
- **Pending technical validation:** `PROPOSED — OWNER APPROVAL REQUIRED` / `TECHNICAL DETAIL — PENDING VALIDATION`. Exact numeric values within the approved ranges (registration IP and email caps, reset initiation email/IP caps, reset confirmation IP/token caps); trusted-proxy configuration and proxy trust chain (§8.4, D-P5-10 explicitly pending list); exact counter collection fields, indexes, bucket width, TTL and cleanup behavior; `Retry-After` handling; Argon2id concurrency/global caps; rate-limit ordering relative to CSRF/pre-auth checks; IPv6 attribution granularity; monitoring/alert thresholds.

---

## 5. Database Design
All protected queries include owner-scoped filters and active-assignment checks against MongoDB on every protected project, assessment, comparison and artifact request; every assignment-history request verifies project ownership against MongoDB. `ALREADY APPROVED` (D-P5-02).
No raw user input in `$where` or unescaped regex. `ALREADY APPROVED`.
Pydantic v2 models validate application payloads before insert. `ALREADY APPROVED`.
8 MB BSON document target / 16 MB hard limit enforced before **every** insert/update. `ALREADY APPROVED`.
Write concern `majority`; read concern `majority`; connection pooling with timeouts; least-privilege MongoDB user; TLS and encryption at rest. `ALREADY APPROVED` (D-P5-10).

### 5.1 Collection Schemas
Status labels distinguish approved policy from proposed field-level implementation details.

| Collection | Fields / purpose | Label |
|---|---|---|
| `users` | `_id` ObjectId; `email` unique lowercase; `password_hash` Argon2id; `role` `developer|researcher|admin`; `display_name?`; `created_at`, `updated_at`; `disabled`. | Policy `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `sessions` | `_id`; `user_id`; `token_hash` unique; `csrf_token_hash` (session-bound hardened CSRF-C binding); `expires_at` TTL; `created_at`, `rotated_at`, `revoked_at`, `last_seen_at`; `user_agent`, `ip_hash` (internal only, never exposed in `SessionView`); 30-min idle / 7-day absolute distinguished in data model. | D-P5-01/D-P5-05, Decision 2 and Decision 3 `ip_hash` non-exposure `ALREADY APPROVED`; exact field names/indexes and pre-auth CSRF context storage `PROPOSED — OWNER APPROVAL REQUIRED` |
| `password_reset_tokens` | `_id`; `user_id`; `token_hash` unique; `created_at`, `used_at`, `expires_at` TTL; `request_id`; 15-min single-use hash-only lifecycle. | D-P5-05 policy `ALREADY APPROVED`; collection fields/indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `projects` | `_id`; `owner_id`; `name`, `description`, `tags`; `created_at`, `updated_at`, `deleted_at` (soft delete). | Owner isolation/soft delete `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `uploads` | `_id`; `project_id`, `owner_id`; `package_json_sha256`, `package_lock_sha256`; `artifact_refs`; `lockfile_version` 2/3; `size_bytes`, `uploaded_at`; `validation_summary`. | Dedup/hash/limits `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `assessments` | `_id`; `assessment_id` UUID unique; `project_id`, `owner_id`, `upload_id`; `status` `queued|running|completed|failed|partial`; lifecycle timestamps; `engine_version`, `assessment_timestamp`, `cache_policy`, `snapshot_ref`, `request_params`; `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, `size_class`; `projections` (bounded); `error_code`, `error_message`. | Canonical result metadata, append-only immutability and 8 MB guard `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `findings` | `_id`; `assessment_id`, `project_id`, `owner_id`; `approach` `A|B|C`; `package_path`, `package_name`, `package_version`; nullable `rank`, `score`, `pre_cap_score`, `s_sev`, `score_a/b/c`, `score_b_pre_cap`, `score_c_pre_cap`, `u_mal`, `u_ctx`, `w_directness`, `w_scope`, `w_depth`, `w_ctx_raw`, `x_ctx`; `tier`, `saturation`, `explanation`, `evidence_status`, `directness`, `environment`, `dependency_depth`, `verified_vulnerability_count`, status/placeholder/warning fields, `unranked_or_excluded`, `raw_evidence_ref`. | Nullable honesty and verbatim projection `ALREADY APPROVED`; exact collection fields `PROPOSED — OWNER APPROVAL REQUIRED` |
| `sensitivity_runs` | `_id`; `assessment_id`, `project_id`, `owner_id`; `variants` (15 SA1–SA10); `unranked_or_excluded`; `metrics` (`Retention@5`, `HighRetention@5`, `MeanRankShift@5`, `MaxRankShift@5`, Spearman, Kendall tau-b, Jaccard, tier changes, saturation, exclusions); `created_at`. | Derived verbatim, 8 MB guard `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `research_overview` | `_id`; `phase`; `curated_summary`; `provenance_label`, `as_of`; `updated_at`. No verification evidence as truth labels. | FR-10 curation boundary `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `artifacts` | `_id`; `artifact_ref`, `sha256`, `size_bytes`; `kind` `assessment_result|report|upload_package_json|upload_package_lock|osv_cache|openssf_snapshot`; `media_type`; `assessment_id`, `project_id`, `owner_id`; `created_at`. | SHA-256-addressed metadata, no raw paths `ALREADY APPROVED`; exact field list `PROPOSED — OWNER APPROVAL REQUIRED` |
| `project_assignments` | `_id`; `project_id`, `owner_id`, `researcher_id`; `granted_by`, `granted_at`, `revoked_at`; `scope: "read_only"`; `audit_note`. | D-P5-02 policy `ALREADY APPROVED`; unimplemented collection fields/indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `idempotency_keys` | `_id`; `owner_id`, `route`, `key`; `request_hash`; `original_status`, `resource_id`; `created_at`, `expires_at` TTL (default 24h). | D-P5-03 policy `ALREADY APPROVED`; exact collection fields/indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `assessment_jobs` | Durable MongoDB-backed job queue with lease/heartbeat/stale recovery; no engine on FastAPI event loop; states `queued → running → completed | failed | partial`. | D-P5-09 policy `ALREADY APPROVED`; exact fields/indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `audit_logs` | `_id`; `request_id`, `user_id`, `owner_id`; `action`, `resource_type`, `resource_id`; `status_code`, `error_code`; `created_at`; plus append-only hash chain, `ip_hash` HMAC-SHA-256 rotating secret, 365-day default retention with incident hold. | D-P5-08/D-P5-10 policy `ALREADY APPROVED`; exact schema/indexes/hash-chain fields `PROPOSED — OWNER APPROVAL REQUIRED` |

### 5.2 Required Indexes and Unique Constraints
| Collection | Index | Label |
|---|---|---|
| `users` | `{email: 1}` unique | `PROPOSED — OWNER APPROVAL REQUIRED` (unique lowercase approved in design) |
| `sessions` | `{token_hash: 1}` unique; `{expires_at: 1}` TTL | `ALREADY APPROVED` (hash-only/TTL design) / exact indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `password_reset_tokens` | `{token_hash: 1}` unique; `{user_id: 1}`; `{expires_at: 1}` TTL | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `projects` | `{owner_id: 1, deleted_at: 1, updated_at: -1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `project_assignments` | `{project_id: 1, researcher_id: 1}` unique with `partialFilterExpression: {revoked_at: null}`; `{researcher_id: 1, revoked_at: 1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `uploads` | `{project_id: 1, uploaded_at: -1}`; `{package_json_sha256: 1, package_lock_sha256: 1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `idempotency_keys` | `{owner_id: 1, route: 1, key: 1}` unique; `{expires_at: 1}` TTL | Unique scope `ALREADY APPROVED` (D-P5-03); exact index `PROPOSED — OWNER APPROVAL REQUIRED` |
| `assessment_jobs` | lease/status/stale-recovery indexes | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `assessments` | `{assessment_id: 1}` unique; `{owner_id: 1, project_id: 1, created_at: -1}`; `{owner_id: 1, status: 1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `findings` | `{owner_id: 1, assessment_id: 1, approach: 1, rank: 1}` partial (`rank` not null); `{owner_id: 1, assessment_id: 1, tier: 1}`; `{owner_id: 1, assessment_id: 1, package_name: 1}` | Null-rank separation `ALREADY APPROVED`; exact indexes `PROPOSED — OWNER APPROVAL REQUIRED` |
| `sensitivity_runs` | `{owner_id: 1, assessment_id: 1}` unique (one per assessment) | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `artifacts` | `{sha256: 1}` unique; `{owner_id: 1, assessment_id: 1, kind: 1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `research_overview` | `{phase: 1, updated_at: -1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |
| `audit_logs` | `{owner_id: 1, created_at: -1}`; `{request_id: 1}` | `PROPOSED — OWNER APPROVAL REQUIRED` |

### 5.3 Ownership, Assignment and Projection Rules
- Every protected query includes `owner_id` plus active `project_assignments` verification (`revoked_at` is null, `scope: "read_only"`) except auth/session and curated research overview reads; researcher comparison authorizes **both** project IDs and requires both projects to belong to the same owner. `ALREADY APPROVED`.
- Canonical projection source: immutable assessment result artifact (`assessments.result_ref`/`result_sha256`) is the single source for `assessments.projections`, `findings`, and `sensitivity_runs`; derived verbatim and rebuildable with no scoring/ranking/severity recalculation. `ALREADY APPROVED`.
- Assessment documents are immutable after `completed`; retries create new assessment documents. `ALREADY APPROVED`.
- MongoDB TTL cleanup is exclusively background data cleanup, never an authorization or credential-expiry mechanism. `ALREADY APPROVED` (D-P5-10).

---

## 6. Artifact Storage
| Item | Specification | Label |
|---|---|---|
| Store type / location | Dedicated local immutable SHA-256-addressed artifact store outside web root; exact backend/location pending. | Store principle/limits `ALREADY APPROVED` (D-P5-04); exact backend/location `PROPOSED — OWNER APPROVAL REQUIRED` |
| Artifact kinds | Exact serialized `_jsonable` engine results, generated reports, raw `package.json`/`package-lock.json`, OSV cache, pinned OpenSSF snapshot. | `ALREADY APPROVED` |
| Size limits | `package.json` ≤ 2 MB; `package-lock.json` ≤ 50 MB; report/download ≤ 100 MB; configurable. | `ALREADY APPROVED` |
| Canonical serialization boundary | Serialize `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes; compute SHA-256 over those bytes; write immutable artifact; record `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, `size_class` in MongoDB; never modify, truncate or reserialize afterward. | `ALREADY APPROVED` |
| Internal interface (candidate) | `put_artifact(data: bytes, kind: ArtifactKind, scope: Scope) -> ArtifactRef{artifact_ref, sha256, size_bytes, media_type, kind}`; `verify_and_open(artifact_ref, expected_sha256) -> bounded stream`. `artifact_ref` is an opaque storage key, never a client path. | `TECHNICAL DETAIL — PENDING VALIDATION` |
| Integrity verification | Verify SHA-256 before every download; fresh owner/active-assignment authorization on every download; raw artifact paths never exposed. | `ALREADY APPROVED` |
| Download headers / streaming | `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`; bounded streaming. | `ALREADY APPROVED` |
| Large responses | Return metadata plus authorized artifact download link rather than embedding oversized results. | `ALREADY APPROVED` |
| Retention and deletion | User-facing deletion of projects/uploads must not rewrite/invalidate immutable research snapshots or append-only audit records; exact retention periods, deletion semantics and research-retention interaction pending. | Preservation rule `ALREADY APPROVED`; exact policy `PROPOSED — OWNER APPROVAL REQUIRED` |
| Encryption / backups | Encryption at rest for artifact store and backups; backup topology, frequency and recovery procedures pending. | Encryption requirement `ALREADY APPROVED` (D-P5-10); topology/frequency/recovery `PROPOSED — OWNER APPROVAL REQUIRED` |

---

## 7. Worker Architecture
| Item | Specification | Label |
|---|---|---|
| Runner model | Dedicated worker polling a MongoDB-backed durable job queue with lease/heartbeat and stale-job recovery (`assessment_jobs`); `assess_dependencies` never runs on the FastAPI event loop. | `ALREADY APPROVED` (D-P5-09) |
| Job states | `queued → running → completed | failed | partial`; `partial` preserves `completed_with_errors` results and existing `open_findings` / `total_findings` fields. | `ALREADY APPROVED` |
| Api status separation | `POST /projects/{id}/assessments` returns `202` with `queued` assessment; frontend polls `/status` until terminal `completed|failed|partial`. | Endpoint/status `ALREADY APPROVED`; 3s poll interval in `AssessmentPage.tsx` `TECHNICAL DETAIL — PENDING VALIDATION` |
| Poll interval, lease duration, heartbeat frequency, stale threshold, retry policy, concurrency limits | Must be configured and documented before implementation. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Lease acquisition / stale recovery mechanics | Atomic `findOneAndUpdate` claim with lease expiry; heartbeat renewal; stale running jobs reclaimed; no duplicate concurrent execution of one job. | `TECHNICAL DETAIL — PENDING VALIDATION` |
| Retry / partial-failure handling | Preserve failed/partial assessment records and sanitized error codes; safe read retries use backoff; retries on completed assessments create new assessment documents; repeated `OSF_UNSAFE_ARCHIVE_ENTRY`, `OSF_UNSAFE_ARCHIVE_PATH` or alignment conflicts raise operational alerts. | `ALREADY APPROVED` |
| Operational alerts | Repeated sanitized alerts without echoing raw archive members or internal/local paths. | `ALREADY APPROVED` (D-P5-06) / dispatch channel `PROPOSED — OWNER APPROVAL REQUIRED` |

---

## 8. Security Controls
### 8.1 Response Security Headers
| Header | Specification | Label |
|---|---|---|
| `Cache-Control: no-store` | All authentication responses including `GET /auth/me`, plus authenticated project, assessment, comparison and artifact responses; shared sensitive response caching prohibited. | `ALREADY APPROVED` (Decision 3 adds all auth responses including `/auth/me`) |
| `Content-Disposition: attachment` | Artifact/report downloads. | `ALREADY APPROVED` |
| `X-Content-Type-Options: nosniff` | Artifact/report downloads. | `ALREADY APPROVED` |
| TLS / HSTS / CSP / Referrer-Policy / frame options / content-type rules | Exact FastAPI middleware values. | `TECHNICAL DETAIL — PENDING VALIDATION` (TLS `ALREADY APPROVED` under D-P5-10) |

### 8.2 Input Validation and Upload Limits
- Pydantic v2 validation on all payloads before MongoDB insert; strict ObjectId/UUID parsing; no raw `$where` or unescaped regex. `ALREADY APPROVED` / exact validators `TECHNICAL DETAIL — PENDING VALIDATION`.
- Accept only `package.json` (≤ 2 MB) and `package-lock.json` (≤ 50 MB) as UTF-8 JSON text; enforce `SUPPORTED_LOCKFILE_VERSIONS = {2, 3}` from `constants.py:30`; bounded upload memory and processing. `ALREADY APPROVED`.
- Reject archives (`.zip`, `.tar`, `.tgz`), executables, symlinks, path traversal and non-regular content; no extraction, no npm install/audit/execution, no automatic remediation. `ALREADY APPROVED`.
- Lexical duplicate-JSON-key pre-check before `validate_project_inputs`, returning `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload hash dedup/idempotency; exact pre-check parser carve-out vs S1 limitation (`input_validation.py:6-11`) pending. `ALREADY APPROVED` (D-P5-11) / parser carve-out `TECHNICAL DETAIL — PENDING VALIDATION`.
- Error envelope and status mapping per §3.1/§3.13; D-P5-06 exact mapping; redact passwords, reset tokens, session tokens, CSRF tokens and other secrets from validation errors, responses and logs; duplicate-email and invalid-reset-token errors enumeration-safe; no raw archive members, local paths, credentials or tokens echoed. `ALREADY APPROVED` (D-P5-06, Decision 3 redaction requirement).

### 8.3 Audit Log Integrity and Verification
- Append-only, hash-chained audit logs; 365-day default retention extendable by owner-approved incident hold; HMAC-SHA-256 rotating-secret `ip_hash`; owner own projects/account, researcher own permitted events, administrator metadata-only fields; auditable events include authentication/password-reset activity, uploads, assessments, assignment grants/revocations and report downloads; no passwords, raw reset tokens, session tokens, CSRF tokens or raw package contents in audit or application logs; ordinary user-facing deletion must not silently rewrite or invalidate historical audit records. `ALREADY APPROVED` (D-P5-08/D-P5-10).
- Exact schema/field definitions, hash-chain construction/verification, verification frequency and integrity-failure handling, incident-hold authorization/review/release, purge mechanism/retention exceptions, administrator metadata visibility boundaries and secret-rotation schedule/procedure remain `PROPOSED — OWNER APPROVAL REQUIRED`.

### 8.4 Trusted Proxy, Secrets, TLS, Encryption, Egress, Backup
| Item | Specification | Label |
|---|---|---|
| Trusted proxy configuration and proxy trust chain | Required for accurate `ip_hash` (D-P5-08/D-P5-10) and per-IP rate limiting (Decision 4). Never trust client-supplied `X-Forwarded-For`/`X-Real-IP` without an explicitly approved proxy hop/CIDR trust chain. | `PROPOSED — OWNER APPROVAL REQUIRED` (D-P5-10 pending list; Decision 4 implementation detail) |
| Secret management | Env vars or approved secret manager; never committed; least-privilege MongoDB user. | `ALREADY APPROVED` (D-P5-10) / rotation schedule/procedure `PROPOSED — OWNER APPROVAL REQUIRED` |
| TLS / encryption at rest | TLS in transit; encryption at rest for MongoDB, artifact store and backups. | `ALREADY APPROVED` (D-P5-10) |
| Network egress | Default-deny egress allowlisted strictly to OSV API and pinned official `ossf/malicious-packages` codeload snapshot; no npm registry installation, package execution, external breached-password API or other unauthorized service. Approved email delivery (Decision 1) requires a separate explicitly approved outbound allowlist entry and authenticated TLS delivery; it must not silently bypass the default-deny policy. | `ALREADY APPROVED` (D-P5-10 policy and Decision 1 email requirement) / provider-specific allowlist and exact firewall/DNS/deployment config `PROPOSED — OWNER APPROVAL REQUIRED` |
| Physical hosting / topology | Hardened single-host/container deployment. | `ALREADY APPROVED` (D-P5-10) / exact topology `PROPOSED — OWNER APPROVAL REQUIRED` |
| Backup and recovery | Encryption at rest for backups required; topology, frequency and recovery procedures pending. | Encryption `ALREADY APPROVED`; topology/frequency/recovery `PROPOSED — OWNER APPROVAL REQUIRED` |
| Logging redaction | Structured JSON logs with `request_id`, `assessment_id`, `project_id`, stage code, duration; redact credentials, session/CSRF/password-reset tokens and sensitive raw package contents. | `ALREADY APPROVED` / exact log schema `TECHNICAL DETAIL — PENDING VALIDATION` |

---

## 9. Engine Integration
### 9.1 Exact S1 → S2 → S3 → S4 → S5 Orchestration
`ALREADY APPROVED` (verified source contract in `PHASE5_WEBSITE_ARCHITECTURE.md` §6; engine unchanged):

1. **Materialize uploaded exact bytes** in an isolated worker-side temporary directory with only `package.json` and `package-lock.json`; never run package scripts or npm commands. `TECHNICAL DETAIL — PENDING VALIDATION` (isolation/temp-dir policy).
2. **S1:** `validation_result = input_validation.validate_project_inputs(project_path)` → `ValidationResult` (`input_validation.py:219`; `SUPPORTED_LOCKFILE_VERSIONS = {2,3}`). Website-only duplicate-JSON-key pre-check runs before this call (D-P5-11).
3. **S2:** `parse_result = dependency_parser.parse_dependencies(validation_result)` → `DependencyParseResult` (`dependency_parser.py:330`).
4. **S3:** `osv_result = osv_enrichment.enrich_dependencies_with_osv(parse_result, ..., assessment_timestamp=ts, ...)` → `OSVEnrichmentResult` (`osv_enrichment.py:487`); HTTP `200` enforced in `osv_client.py`; positive match retained per CL-5 (`osv_enrichment.py:434-466`).
5. **S4:** `openssf_result = openssf_enrichment.enrich_dependencies_with_openssf(parse_result, ..., snapshot_ref=..., assessment_timestamp=ts, ...)` → `OpenSSFMaliciousEnrichmentResult` (`openssf_enrichment.py:215`); HTTP `200` and archive guards in `openssf_client.py`; exact npm version match only (`openssf_enrichment.py:193-211`); `completed_with_errors`/partial behavior at `openssf_enrichment.py:294-307` preserved.
6. **S5:** `result = pipeline.assess_dependencies(validation_result, parse_result, osv_result, openssf_result, run_sensitivity=True)` (`pipeline.py:68-172`) → serializable dict with `assessment_status`, `validation`, `alignment`, `findings`, `scoring`, `evaluation` (`RQ1 not_evaluated`, `RQ2`, `RQ3`), `sensitivity`, `counts`, `limitations`.

- **Critical contract:** `assess_dependencies` does **not** call S1–S4; the worker/engine adapter orchestrates them and passes their results. It fails closed on invalid/conflicting input via `_failed_result` (`pipeline.py:41-65`). `ALREADY APPROVED`.
- **Allowed orchestration parameters:** `assessment_timestamp`, `snapshot_ref`, OSV cache policy (`VALID_CACHE_MODES = {"read_write","read_only","off"}`, `VALID_FRESHNESS_POLICIES = {"use_cache_within_ttl","refresh"}`), OpenSSF cache mode (`{"read_write","read_only"}`), timeouts/retries/backoff; exact allowlisted values and defaults `TECHNICAL DETAIL — PENDING VALIDATION` subject to D-P5-03 explicit bounded allowlist `ALREADY APPROVED`.
- **Engine adapter module:** `engine/engine_adapter.py` is the sole bridge from website layer to `src/dep_risk`; PyMongo must never be coupled to `src/dep_risk`. `ALREADY APPROVED` (`PHASE5_WEBSITE_ARCHITECTURE.md` §5, `PHASE5_MONGODB_DESIGN.md` §Status).
- **Frozen contract (never reimplemented or overridden):** `constants.py:6-30` (`MAL_UPLIFT=40`, `CONTEXT_UPLIFT_MAX=10`, `CONTEXT_UPLIFT_MAX_DEPTH=15`, `SEVERITY_MAX=10`, weights, `SEVERITY_UNKNOWN_PLACEHOLDER=2.0`, `RISK_THRESHOLDS`, `SUPPORTED_LOCKFILE_VERSIONS={2,3}`), A/B/C formulas (`scoring.py:195-257`), nine tie-breakers (`scoring.py:317-330`), SA1–SA10 (`sensitivity.py:170-326`), metrics (`evaluation.py:96-306`), severity rules (`severity_parser.py`), eligibility/status semantics. `ALREADY APPROVED`.

### 9.2 Canonical Result Serialization and Projection Derivation
- Serialize `_jsonable(result)` once to exact bytes; compute SHA-256 over those bytes; write immutable SHA-256-addressed artifact; store only `result_ref`, `result_sha256`, `result_bytes`, `result_media_type`, `size_class` and bounded projections in MongoDB. `ALREADY APPROVED`.
- Rebuild `assessments.projections`, `findings` and `sensitivity_runs` verbatim from that exact artifact with **no** scoring, ranking or severity recalculation; enforce 8 MB BSON target / 16 MB hard limit before every insert/update. `ALREADY APPROVED`.
- Exact projection construction code and canonical JSON byte encoding settings (UTF-8, separators, `ensure_ascii`) `TECHNICAL DETAIL — PENDING VALIDATION` (must ensure byte-identical reproducibility from the stored artifact).
- Preserve `pre_cap_scores`, `capped_scores`, `saturation`, `evidence_status`, `explanation`, `verified_vulnerability_count`, `warnings`, `missing_severity_vuln_ids`, `unranked_or_excluded`, `overall_*_status`, `severity_status`, `RQ1 not_evaluated`, `RQ3` limitations and `open_findings`/`total_findings`. `ALREADY APPROVED`.

---

## 10. Frontend Reconciliation
Read-only comparison against `frontend/`; **no frontend code modified**.

| Finding | Evidence | Label / Required action |
|---|---|---|
| Endpoint map aligns with proposed Phase 5 REST §2; previously suspected "extra" routes are documented proposed endpoints. | `frontend/src/api/endpoints.ts:3-27` | `ALREADY APPROVED` (paths match proposed doc); auth response schemas `ALREADY APPROVED` (Decision 3); exact non-auth response schemas still `PROPOSED — OWNER APPROVAL REQUIRED` |
| Missing frontend wrappers | No wrapper for `DELETE /auth/sessions/{session_id}`, `GET /assignments/me`, `POST /projects`, `PATCH`/`DELETE /projects/{project_id}`, assignment create/list/revoke, `POST /auth/change-password`, `GET /auth/sessions`, `GET /research/overview`, `GET /audit-logs`. | `TECHNICAL DETAIL — PENDING VALIDATION` (frontend work deferred until schemas approved; no frontend edits in Step 2) |
| Inconsistent CSRF handling | `setCsrfToken` never called; `AuthContext.tsx` only calls `clearCsrfToken`; `client.ts:59-65` sends `X-CSRF-Token` only when token present; `auth.ts:12,16,28,32` sends `register`, `login`, `requestPasswordReset` and `confirmPasswordReset` with `csrf: false`. | Approved hardened CSRF-C policy `ALREADY APPROVED` (Decision 2, §3.4); frontend reconciliation required to read the `__Host-` CSRF cookie, call `setCsrfToken`, echo `X-CSRF-Token` on register/login/password-reset and authenticated mutations, and supply separate reset-flow CSRF on confirmation. `TECHNICAL DETAIL — PENDING VALIDATION` (no frontend edits in Step 2) |
| Mock-only/hardcoded views or blocked live submit | `OverviewPage.tsx:16-28` hardcoded `[MOCK DATA]` tier counts and recent assessments even in normal mode; `UploadPage.tsx:20-25` live upload blocked; `HistoryPage.tsx:33-38` live compare blocked; `App.tsx:46-53,91-100` `PlaceholderPage` for findings/rankings/sensitivity/history/research/reports/settings/upload. | `TECHNICAL DETAIL — PENDING VALIDATION` (wire after approved schemas; no frontend edits now) |
| Admin navigation vs authorization mismatch | `navigation.ts:4-13` exposes Overview, Projects, Findings, Risk Rankings, Sensitivity, History & Compare, Research, Reports to `admin`; `App.tsx` restricts upload/settings to `developer`; D-P5-08/D-P5-10 restrict admin to metadata-only operational audit/maintenance with no raw project data. | `PROPOSED — OWNER APPROVAL REQUIRED` (admin UI screen scope not separately approved; reconcile before frontend changes) |
| Permissive frontend types / response normalization | `types.ts:24-130` uses optional fields plus `[key: string]: unknown`; `normalize.ts:10-19` accepts arrays or `items|projects|assessments|findings|uploads|variants|data`. | `PROPOSED — OWNER APPROVAL REQUIRED` (fix canonical API response envelopes first; then align frontend types) |
| Auth bootstrap dependency | `AuthContext.tsx:53-58` login ignores returned body and calls `refresh()` → `GET /auth/me`; `/auth/me` must return approved `User{id,email,role,display_name: str \| None}` allowlist with explicitly nullable `display_name` consistent in backend and frontend contracts. | `ALREADY APPROVED` (Decision 3 `User` allowlist and `/auth/me` schema); `TECHNICAL DETAIL — PENDING VALIDATION` for frontend alignment |
| Error sanitization alignment | `errors.ts:28-53,36` generic 401/429 ("Too many requests. Please try again later."), bounds untrusted messages ≤200 chars, rejects `<`/`>`; matches approved generic auth/rate-limit policy and Decision 4 Option A uniform generic `429`. | `ALREADY APPROVED` (policy alignment; no frontend edits required for generic `429`) |
| Report download link behavior | `ReportPage.tsx:9,21` direct `<a href>` to `${API_BASE_URL}/api/v1/assessments/{id}/report`; same-origin cookie works with `VITE_API_BASE_URL=""`, cross-origin base URL would not send `HttpOnly` session cookie. | `TECHNICAL DETAIL — PENDING VALIDATION` (same-origin deployment preference; trusted-proxy/cookie domain pending) |

---

## 11. Outstanding Owner Decisions
Every item below is `PROPOSED — OWNER APPROVAL REQUIRED` unless otherwise noted; none may be selected by inference or for frontend convenience. Decisions 1, 2, 3 and 4 are `OWNER APPROVED`; provider-specific email configuration, session-list/revocation endpoints, trusted-proxy configuration and auth/session/CSRF/rate-limit implementation details remain pending.

1. **Password-reset delivery channel** — OWNER APPROVED — Email delivery, subject to the approved security requirements in §3.3. Provider-specific configuration remains pending. Unresolved provider-specific items listed in §3.3: email provider; SMTP versus HTTPS API; sender email address or domain; provider credentials/configuration; outbound network allowlist entries; delivery-failure handling and monitoring configuration.
2. **CSRF protection policy** — OWNER APPROVED — Hardened CSRF-C with server-side session/pre-auth binding and separate reset-flow-bound CSRF protection. Unresolved technical details (token entropy, encoding, lifecycle, rotation mechanics, pre-auth context storage, reset-flow implementation details and multi-tab behavior) are listed in §3.4.
3. **Authentication payload and response schemas** — OWNER APPROVED — Authentication payload and response schemas, User/SessionView allowlists, session-cookie policy, registration behaviour, reset/change-password responses, validation redaction and authentication no-store policy. Unresolved implementation details (exact generic `202`/`200` bodies, exact session cookie name and `Max-Age`/`Expires`, Argon2id parameters, token entropy/encoding/hashing, exact rate-limit values within the Decision 4 approved ranges, trusted-proxy handling and detailed CSRF lifecycle mechanics) remain pending; `GET /auth/sessions` and `DELETE /auth/sessions/{session_id}` are explicitly outside this decision and require separate review.
4. **Rate limits, account lockout and trusted-proxy IP attribution** — OWNER APPROVED — Balanced rate-limiting policy and enumeration-safe Option A. Approved login limits, registration/reset ranges, Option A enumeration protection and fixed 15-minute temporary lockout are specified in §4.4; exact numeric values within the approved ranges, trusted-proxy configuration and detailed implementation parameters remain pending technical validation (§4.4, §8.4).
5. **Multipart upload field names and payload schema** for `POST /projects/{project_id}/uploads` (frontend live upload blocked).
6. **Assessment creation request fields and explicit bounded orchestration-parameter allowlist** for `POST /projects/{project_id}/assessments` (frontend live start blocked).
7. **Assessment comparison request payload and response schema** for `POST /assessments/compare` (frontend live compare blocked).
8. **Canonical list response envelopes, pagination cursor format, filter/sort keys** for all list endpoints; exact `findings`, `scores`, `sensitivity`, `history`, `research/overview`, `audit-logs` response schemas.
9. **Assignment endpoint finality and schemas** — `GET /projects/{project_id}/assignments`, `GET /assignments/me`, `POST`/`DELETE` assignment payloads and filters (policy approved; exact paths/fields proposed).
10. **Artifact-store backend/location, retention periods and deletion semantics** vs immutable research snapshots and append-only audit records; readable-report generation format and `?kind=` selector.
11. **Worker parameters** — poll interval, lease duration, heartbeat frequency, stale-job threshold, retry policy, concurrency limits, operational-alert channel.
12. **Audit-log technical specification** — exact schema/field definitions, hash-chain construction/verification, verification frequency, integrity-failure handling, incident-hold authorization/review/release, purge mechanism/retention exceptions, administrator metadata visibility boundaries.
13. **Deployment/operations pending items under D-P5-10/D-P5-08/D-P5-05/D-P5-11** — physical hosting/topology, secret-rotation schedule/procedure, backup topology/frequency/recovery, exact network/firewall/DNS configuration, duplicate-JSON-key parser carve-out, Argon2id parameters, local/offline breached-password mechanism if any.
14. **`admin` UI scope** — reconcile frontend `navigation.ts` admin access with metadata-only operational maintenance under D-P5-08/D-P5-10.
15. **Documentation interpretation note carried from Phase 5 completion report §9:** the owner instruction phrase "all eleven decisions" conflicts with the explicit inclusive range `D-P5-01` through `D-P5-12` (12 decisions); the register records 12 approved. Confirm no correction is required.

---

## 12. Implementation Dependencies
| Dependency | Requirement | Label |
|---|---|---|
| Backend runtime packages | FastAPI, Uvicorn, Pydantic v2, PyMongo, Argon2id implementation; website-layer only; separate install approval required. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Backend test/dev packages | HTTP test client (`httpx`/`TestClient`), worker/test harness, MongoDB test fixtures or mocked repository, offline OSV/OpenSSF fixtures; no live malicious package execution or npm install. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| MongoDB server | Running MongoDB instance for local development, contract/security testing and index verification; least-privilege user; TLS/encryption at rest. | TLS/least privilege `ALREADY APPROVED`; provisioning `PROPOSED — OWNER APPROVAL REQUIRED` |
| Artifact store | Local immutable SHA-256-addressed directory/backend outside web root with configured location and retention policy. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Network/egress | Default-deny firewall/DNS allowlist under D-P5-10; enumerated approved entries are OSV API + pinned OpenSSF codeload. Approved email delivery (Decision 1) requires a separate explicitly approved outbound allowlist entry; no silent bypass or default allow. | Policy `ALREADY APPROVED`; provider-specific allowlist/configuration `PROPOSED — OWNER APPROVAL REQUIRED` |
| Secrets/TLS | Environment variables or approved secret manager (including email-provider credentials once configured); TLS certificates; HMAC rotating secret for `ip_hash`. | Policy `ALREADY APPROVED`; provisioning/rotation `PROPOSED — OWNER APPROVAL REQUIRED` |
| `src/dep_risk` / `pyproject.toml` | Remain stdlib-only and unchanged (`dependencies = []`). | `ALREADY APPROVED` |
| Frontend npm environment | Already installed/locked; Phase 6 verified `npm run typecheck`, `npm run lint`, `npm test` (2 files, 7 tests), `npm run build` (no >500 kB warning). | `ALREADY APPROVED` (Phase 6 evidence) |
| Decision gate | Remaining §11 decisions (items 5–15, plus provider-specific email configuration under item 1, CSRF implementation details under item 2, auth implementation details under item 3 and exact rate-limit values/trusted-proxy configuration under item 4) required before Step 3 implementation of CSRF technical details, email delivery configuration, session-list/revocation endpoints, upload, assessment start, compare, artifact retention, worker parameters and audit detail. | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Verification commands for Step 3 (not run in Step 2) | `PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -p no:cacheprovider -o addopts= -q -rs` (historical baseline `545 passed, 1 skipped`); frontend `npm run typecheck && npm run lint && npm test && npm run build`; `git diff --check`. | `TECHNICAL DETAIL — PENDING VALIDATION` |

---

## 13. Step-by-Step Implementation Blueprint
The blueprint below is `PROPOSED — OWNER APPROVAL REQUIRED` as a sequence; each step must be separately authorized before execution. Step 3 has **not** started.

- **B1 — Foundation and dependency authorization.** Create website backend package layout (`api/v1/routers`, `schemas`, `services`, `repositories`, `engine/engine_adapter.py`, `core`), config from env/secret manager, structured logging/redaction, security headers, error envelope. Gate: owner approves §12 runtime/test dependencies and §11 deployment pending items. Controls: D-P5-10 `ALREADY APPROVED`.
- **B2 — MongoDB and artifact store.** Implement PyMongo connection (majority write/read, pooling/timeouts, least-privilege user), collections/indexes per §5, 8 MB BSON guard on every insert/update, immutable SHA-256-addressed artifact store interface per §6, canonical artifact metadata and no raw paths. Gate: §11 artifact backend/location/retention decisions approved. Controls: D-P5-03, D-P5-04 `ALREADY APPROVED`.
- **B3 — Auth, sessions, CSRF, RBAC, rate limiting, approved email reset delivery and audit foundation.** Implement Argon2id ≥12 chars, MongoDB `sessions` + `token_hash` + approved `__Host-`-prefixed `HttpOnly`/`Secure`/`SameSite=Strict`/`Path=/` session cookie with no `Domain`, rotation/fixation/revocation, 30-min idle / 7-day absolute server-side checks, approved `User`/`SessionView` allowlists (no `ip_hash` exposure in `SessionView`), no auto-login on registration, generic `202`/`200` reset and password-change responses, full session revocation on password change/reset, validation/error secret redaction and `Cache-Control: no-store` on all auth responses including `/auth/me`, approved hardened CSRF-C (Decision 2) with server-side session/pre-auth binding and separate reset-flow-bound CSRF, approved balanced rate limiting/lockout and Option A enumeration-safe `429` (Decision 4, §4.4), approved email password-reset delivery per §3.3 (provider-specific configuration pending), append-only hash-chained audit logs. Gate: §11 Decisions 1–4 approved for email-delivery, CSRF, auth schema and balanced rate-limiting policies; §11 item 12 plus provider-specific email, CSRF, auth and exact rate-limit/trusted-proxy implementation details and separate review of session-list/revocation endpoints still required. Controls: D-P5-01, D-P5-02, D-P5-05, D-P5-07, D-P5-08, D-P5-10 and Decisions 1–4 `ALREADY APPROVED`.
- **B4 — Engine adapter and durable worker.** Implement sole `engine/engine_adapter.py` bridge calling exact S1→S2→S3→S4→S5 sequence, website-only duplicate-JSON-key pre-check, canonical single serialization boundary + SHA-256 + immutable artifact, verbatim projection derivation, approved error/status mapping including D-P5-06, durable `assessment_jobs` worker with lease/heartbeat/stale recovery and `queued → running → completed | failed | partial`. Gate: §11 items 5, 6, 11 approved. Controls: D-P5-06, D-P5-09, D-P5-11 `ALREADY APPROVED`; `src/dep_risk` unchanged `ALREADY APPROVED`.
- **B5 — REST routers and Pydantic v2 schemas.** Implement `/api/v1` auth, projects, assignments, uploads, assessments, findings/reports, research and audit routers with owner/active-assignment repository filters, fresh authz per artifact download, `Cache-Control: no-store`, idempotency keys, duplicate upload hash dedup and compare dual-project authorization. Gate: auth schemas approved under §11 Decision 3; §11 items 5–10 still required. Controls: D-P5-02, D-P5-03, D-P5-04 and Decision 3 `ALREADY APPROVED`.
- **B6 — Security and deployment hardening.** Apply default-deny egress allowlist (including any separately explicitly approved email-delivery outbound allowlist entry; no silent bypass), safe download headers and bounded streaming, audit log integrity verification, trusted-proxy configuration, TLS/encryption, secret rotation and backup/recovery procedures. Gate: §11 items 12–13 approved, provider-specific email allowlist approved and Decision 4 trusted-proxy configuration under §11 item 4 validated. Controls: D-P5-08, D-P5-10 and Decisions 1 and 4 `ALREADY APPROVED`.
- **B7 — Verification suite.** Run Python unit/integration/contract/security/data-integrity tests with offline cached engine fixtures (OSV/OpenSSF mocked), upload fuzzing, IDOR/assignment/revocation, idempotency replay/conflict, BSON size guard, canonical artifact SHA-256 and exact-byte preservation, nullable rank/severity/score preservation, projection rebuildability, secret-leak log checks, dependency confinement, and OpenAPI/frontend type parity; confirm historical `545 passed, 1 skipped` remains green. `TECHNICAL DETAIL — PENDING VALIDATION` (execution authorized in Step 3).
- **B8 — Frontend contract reconciliation and documentation.** After owner-approved schemas exist, align frontend hardened CSRF-C cookie/header bootstrap, missing API wrappers, blocked upload/start/compare submits, Overview live data, placeholder pages, admin nav scope and response types; prepare Phase 7 completion report pending owner approval. `PROPOSED — OWNER APPROVAL REQUIRED` (no frontend edits or register updates in Step 2).
