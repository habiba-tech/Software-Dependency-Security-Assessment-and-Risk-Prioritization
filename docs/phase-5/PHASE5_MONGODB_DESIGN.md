# Phase 5 — MongoDB Collection and Index Design

## Status and Scope
- Design artifact only; no MongoDB instance, PyMongo code, index creation script, or dependency installation is part of Phase 5. All collection, field, and index designs below are **proposed**, not implemented. Phase 5 remains `PENDING APPROVAL`.
- Owner decisions: **D-P5-01 through D-P5-12 are APPROVED**; exact owner-approved wording is preserved in `PHASE5_WEBSITE_ARCHITECTURE.md` §11. Items labelled "pending technical specification" are implementation details not resolved by these decisions.
- Database: **MongoDB**, accessed with **PyMongo** (owner decision; replaces all earlier SQLite assumptions).
- MongoDB has a **16 MB BSON document limit**. Never assume the complete serialized `_jsonable` engine output fits in one document; enforce a conservative **8 MB BSON document target** and store exact serialized engine results and generated reports as immutable artifacts outside the web root.
- All protected collections use owner-scoped authorization plus active-assignment checks for researcher reads verified against MongoDB on every protected project, assessment, comparison and artifact request (approved D-P5-02 Option A); every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner (approved D-P5-02 assignment-history clarification); `src/dep_risk` remains standard-library-only and is never coupled to PyMongo.
- Companion docs: `PHASE5_WEBSITE_ARCHITECTURE.md`, `PHASE5_REST_API.md`, `PHASE5_UI_WIREFRAMES.md`.

## 1. Collections
### `users`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `email` | string | Unique lowercase, unique index. |
| `password_hash` | string | Argon2id only (approved D-P5-05); minimum 12-character passwords; never stored or logged in plaintext. |
| `role` | enum | `developer`, `researcher`, `admin`. |
| `display_name` | string | Optional. |
| `created_at`, `updated_at` | UTC datetime | Timestamps. |
| `disabled` | boolean | Soft deactivation. |

Password-change and session-invalidation policy approved under **D-P5-05** (authenticated password change with CSRF invalidates all active sessions including the current session, requiring fresh authentication); any local/offline breached-password checking requires separate technical specification and no unauthorized network egress. Approved D-P5-07 uses MongoDB-backed atomic sliding-window counters scoped per IP and per account (recommended defaults 10 failed attempts/account and 30/IP per 15-minute window trigger a fixed 15-minute lockout, no permanent lockout, generic `429`); exact thresholds, lockout duration, trusted-proxy IP attribution, collection fields and cleanup details remain **pending technical specification**.

### `sessions` (approved D-P5-01 Option B — server-side sessions)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `user_id` | ObjectId | Ref `users._id`. |
| `token_hash` | string | SHA-256 of the opaque server-side session cookie token; unique index. No JWT or refresh token. |
| `csrf_token_hash` | string | Hash of the session-bound synchronizer CSRF token for cookie-authenticated state-changing requests (approved D-P5-05; exact token transport and implementation details subject to technical specification). |
| `expires_at` | UTC datetime | TTL index; session data model must distinguish 30-minute idle expiration from 7-day absolute expiration and enforce both server-side on every authenticated request (approved D-P5-05; exact field names/indexes are proposed implementation details; MongoDB TTL cleanup is background data cleanup only and never an authorization or credential-expiry mechanism under approved D-P5-10 Option A). |
| `created_at`, `rotated_at`, `revoked_at`, `last_seen_at` | UTC datetime | Session rotation (login/logout), fixation protection, server-side revocation and activity audit; password change or successful password reset invalidates all active sessions including the current session (approved D-P5-05). |
| `user_agent`, `ip_hash` | string | Optional minimal audit metadata; `ip_hash` uses HMAC-SHA-256 with a rotating secret (approved D-P5-10 Option A; secret-rotation schedule/procedure remain subject to separate technical specification). |

### `password_reset_tokens` (approved D-P5-05 policy; collection fields/indexes proposed)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `user_id` | ObjectId | Ref `users._id`. |
| `token_hash` | string | Secure hash of a cryptographically unpredictable single-use reset token (never plaintext); unique index. |
| `created_at`, `used_at`, `expires_at` | UTC datetime | 15-minute single-use token lifecycle; `expires_at` TTL index. Expired or consumed tokens are rejected on every use even if TTL cleanup has not occurred. Successful reset invalidates the consumed token and all active sessions. |
| `request_id` | string | Audit traceability. |

Reset-token delivery channel remains undecided and requires a separate owner decision. Unauthenticated reset confirmation uses reset-flow-bound CSRF bound to the reset transaction, not exposing the raw reset token unnecessarily and validated server-side (exact token transport, endpoint payloads and implementation details remain subject to technical specification). Reset initiation and confirmation responses must not disclose whether an account exists.

### `projects`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `owner_id` | ObjectId | Ref `users._id`; required in every query. |
| `name`, `description`, `tags` | string / string[] | Display metadata. |
| `created_at`, `updated_at`, `deleted_at` | UTC datetime | Soft delete. |

### `uploads`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `project_id`, `owner_id` | ObjectId | Ownership + scope. |
| `package_json_sha256`, `package_lock_sha256` | string | Integrity identifiers. |
| `artifact_refs` | object | Paths/keys to immutable artifact store (outside web root). |
| `lockfile_version` | int | `2` or `3` (S1 `SUPPORTED_LOCKFILE_VERSIONS`). |
| `size_bytes`, `uploaded_at` | int / UTC datetime | Limits/audit. |
| `validation_summary` | object | S1 `package_json_validation`, `package_lock_validation` summary; no secrets. |

### `assessments` (append-only / immutable)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `assessment_id` | UUID string | Stable API identifier; unique index. |
| `project_id`, `owner_id`, `upload_id` | ObjectId | Scope. |
| `status` | enum | `queued`, `running`, `completed`, `failed`, `partial`. |
| `created_at`, `started_at`, `finished_at` | UTC datetime | Lifecycle. |
| `engine_version`, `assessment_timestamp` | string | Provenance; passed to OSV/OpenSSF. |
| `cache_policy`, `snapshot_ref` | object / string | OSV/OpenSSF provenance (`ossf/malicious-packages` pinned snapshot). |
| `request_params` | object | Safe subset of orchestration parameters (no credentials). |
| `result_ref`, `result_sha256`, `result_bytes` | string / int | Reference, SHA-256, and byte length of the exact serialized `_jsonable` output of `pipeline.assess_dependencies` stored as an immutable artifact outside the web root; never modify, truncate, or reserialize the original engine result. |
| `result_media_type`, `size_class` | string | Media type (`application/json`) and classification (`inline_small` or `artifact`); conservative 8 MB BSON target, never embed oversized results. |
| `projections` | object | Bounded query projections (findings, sensitivity summary) derived verbatim from the canonical immutable result artifact; rebuildable from `result_ref` with no scoring/ranking recalculation. Canonical source for `assessments.projections`, `findings` and `sensitivity_runs` (§3). |
| `error_code`, `error_message` | string | Sanitized failure details using verified source identifiers. |

### `findings` (derived query projection per assessment)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `assessment_id` | UUID string | Ref `assessments.assessment_id`. |
| `project_id`, `owner_id` | ObjectId | Scope. |
| `approach` | enum | `A`, `B`, `C`. |
| `package_path`, `package_name`, `package_version` | string | Exact engine values. |
| `rank` | int \| null | Exact `ScoredFinding.rank`; nullable; never convert null to `0` or an artificial rank such as `i + 1`. |
| `score`, `pre_cap_score` | float \| null | Exact `ScoredFinding.to_dict()` fields; nullable to represent upstream unavailable values; no recomputation and never coerce null to `0`. |
| `s_sev` | float \| null | Exact `ScoredFinding.s_sev`; nullable; never coerce null to `0`. |
| `tier`, `saturation` | string / bool | Exact engine tier and saturation flags. |
| `score_a`, `score_b`, `score_c`, `score_b_pre_cap`, `score_c_pre_cap` | float \| null | Exact values; nullable where upstream is unavailable; no recomputation and never coerce null to `0`. |
| `u_mal`, `u_ctx`, `w_directness`, `w_scope`, `w_depth`, `w_ctx_raw`, `x_ctx` | float \| null | Exact breakdown; nullable where upstream is unavailable; never coerce null to `0`. |
| `pre_cap_scores`, `capped_scores` | object (`float \| null` values where unavailable) | Exact dicts; no recomputation. |
| `explanation`, `evidence_status` | string / object | Exact engine text/status, preserving `unknown` vs `not_found_in_snapshot` vs confirmed findings. |
| `directness`, `environment`, `dependency_depth`, `verified_vulnerability_count` | string / int / string | Exact finding metadata. |
| `has_verified_vulnerability`, `has_confirmed_malicious`, `overall_vulnerability_status`, `overall_malicious_status`, `severity_status`, `missing_severity_vuln_ids`, `severity_placeholder_applied` | bool / string / string[] / bool | Exact preservation, including U1–U3 placeholders/warnings. |
| `unranked_or_excluded` | object[] | Bounded projection of `UnrankedFinding` entries with `severity_aggregate: float \| null`, `score: float \| null`, `status`, and `reason`; not ranked as `0`. |
| `raw_evidence_ref` | string | Pointer to the full raw finding in the immutable assessment result artifact; raw artifact paths are never exposed to clients. |

Ranked `ScoredFinding` rows carry concrete float scores (`scoring.py:74-142`), while `UnrankedFinding` entries (`sensitivity.py:28-42`) carry nullable `severity_aggregate` and `score`; the nullable column types above preserve upstream unavailability without coercing to zero.

### `sensitivity_runs`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `assessment_id`, `project_id`, `owner_id` | string / ObjectId | Scope. |
| `variants` | object[] | SA1–SA10 15 variant configurations, exact `variant_id`/metrics from `sensitivity.py`. |
| `unranked_or_excluded` | object[] | Exact `UnrankedFinding` entries with `severity_aggregate: float \| null` and `score: float \| null`; never coerced to zero or `i + 1`. |
| `metrics` | object | `compare_rankings` outputs: `Retention@5`, `HighRetention@5`, `MeanRankShift@5`, `MaxRankShift@5`, Spearman, Kendall tau-b, Jaccard, tier changes, saturation, exclusions. |
| `created_at` | UTC datetime | Timestamp. |

Derived verbatim from the canonical immutable result artifact (§3); enforce the 8 MB BSON target / 16 MB hard limit before insert/update (oversized payloads stay in the artifact store with metadata/reference).

### `research_overview` (curated read-only researcher view)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `phase` | string | Preparation/experiment phase label. |
| `curated_summary` | object | Curated counts/status only; **never** verification evidence as final truth labels; no direct filesystem access to `evaluation/`. |
| `provenance_label`, `as_of` | string / UTC datetime | Curated-source provenance label, curation authority and freshness timestamp; verification evidence is never shown as final truth. |
| `updated_at` | UTC datetime | Timestamp. |

### `artifacts` (artifact metadata; immutable)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `artifact_ref`, `sha256`, `size_bytes` | string / int | SHA-256-addressed immutable object outside the web root; `artifact_ref` is an internal storage key, never a raw path exposed to clients. |
| `kind` | enum | `assessment_result`, `report`, `upload_package_json`, `upload_package_lock`, `osv_cache`, `openssf_snapshot`. |
| `media_type` | string | e.g. `application/json`. |
| `assessment_id`, `project_id`, `owner_id` | string / ObjectId | Scope and traceability. |
| `created_at` | UTC datetime | Timestamp. |

### `project_assignments` (approved D-P5-02 Option A policy and assignment-history clarification; proposed unimplemented collection details)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `project_id`, `owner_id`, `researcher_id` | ObjectId | Target project, owning developer, assigned researcher. |
| `granted_by`, `granted_at`, `revoked_at` | ObjectId / UTC datetime | Grant/revoke traceability; no automatic expiry, revocation is explicit via `revoked_at`. |
| `scope` | string | Fixed `"read_only"`; researchers cannot write or delete project resources. |
| `audit_note` | string | Human-readable reason/reference for audit log. |

Project owners exclusively create, view and revoke researcher assignments; no silent administrator privileges. Owners can view complete assignment history for their own projects, including active and revoked assignments; revoked assignment records remain available in the owner's assignment history. Researchers can view only their own active assignments; they cannot view other researchers' assignments or access revoked assignments through their self-view. Every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner. Revocation takes effect on the next protected request but does not terminate the researcher's entire login session. Shared sensitive response caching is prohibited; authenticated project and artifact responses use `Cache-Control: no-store`, and artifact downloads require fresh authorization on every request.

The approved policy above is distinct from the proposed, unimplemented collection fields, indexes and queries below; no specific field, index implementation, listing filter or query has been approved by this clarification.

### `idempotency_keys` (approved D-P5-03 policy; collection fields/indexes proposed)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `owner_id`, `route`, `key` | ObjectId / string | Unique composite key `(owner_id, route, key)`. |
| `request_hash` | string | Canonical normalized request hash for conflict detection (approved D-P5-03); exact normalization rules and allowlisted orchestration parameters pending technical specification. |
| `original_status`, `resource_id` | int / string | Original `201`/`202` response status and created resource reference. |
| `created_at`, `expires_at` | UTC datetime | Configurable default 24h TTL metadata (approved D-P5-03); exact expiration handling, concurrency/locking and collection fields/indexes remain **pending technical specification**. |

Approved D-P5-03 precedence: duplicate-upload hash deduplication (approved D-P5-02 Option A) is evaluated first; assessment idempotency never overrides upload deduplication semantics; identical normalized hash replays the stored response/resource and differing hash returns `409 IDEMPOTENCY_CONFLICT` without executing the engine.

### `assessment_jobs` (approved D-P5-09 policy; collection fields/indexes proposed)
- Assessments execute on a dedicated worker polling a MongoDB-backed durable job queue with lease/heartbeat and stale-job recovery; `assess_dependencies` never runs on the FastAPI event loop.
- Job states are `queued → running → completed | failed | partial`, with `partial` preserving `completed_with_errors` results and existing `open_findings` / `total_findings` fields.
- Exact poll interval, lease duration, heartbeat frequency, retry policy, concurrency limits, collection fields and indexes remain **pending technical specification**.

### `audit_logs` (approved D-P5-08 Option A policy; collection fields/indexes proposed)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `request_id`, `user_id`, `owner_id` | string / ObjectId | Traceability. |
| `action`, `resource_type`, `resource_id` | string | e.g. `upload.create`, `assessment.start`, `project_assignment.grant|revoke`. |
| `status_code`, `error_code` | int / string | Sanitized outcome. |
| `created_at` | UTC datetime | Timestamp. |

Approved under **D-P5-08 Option A**: append-only and hash-chained with default 365-day retention extendable by an authorized owner-approved incident hold; authentication/password-reset activity, uploads, assessments, researcher assignment grants/revocations and report downloads are auditable events; project owners may view events for their own projects/account subject to ownership verification, researchers only their own permitted events, and administrators metadata-only operational fields; passwords, raw reset tokens, session tokens, CSRF tokens and raw package contents are never written to audit or application logs; `ip_hash` uses HMAC-SHA-256 with a rotating secret (D-P5-10); ordinary user-facing deletion shall not silently rewrite or invalidate historical audit records. Exact schema/field definitions, hash-chain construction/verification, verification frequency/integrity-failure handling, incident-hold authorization/review/release, purge mechanism/retention exceptions, administrator metadata visibility boundaries and collection fields/indexes remain subject to separate technical specification.

## 2. Index Design
| Collection | Index | Purpose |
|---|---|---|
| `users` | `{email: 1}` unique | Login lookup. |
| `sessions` | `{token_hash: 1}` unique; `{expires_at: 1}` TTL | Approved D-P5-01 Option B server-side session lookup/expiry; 30-minute idle and 7-day absolute server-side checks approved under D-P5-05 (distinguished in the data model; exact field names/indexes proposed); MongoDB TTL cleanup is background data cleanup only and never an authorization or credential-expiry mechanism under approved D-P5-10 Option A. |
| `password_reset_tokens` | `{token_hash: 1}` unique; `{user_id: 1}`; `{expires_at: 1}` TTL | Approved D-P5-05 cryptographically unpredictable, single-use, hash-only reset tokens with 15-minute expiry; expired/consumed tokens rejected even before TTL cleanup (collection fields/indexes proposed). |
| `projects` | `{owner_id: 1, deleted_at: 1, updated_at: -1}` | Owner project list. |
| `project_assignments` | `{project_id: 1, researcher_id: 1}` unique with `partialFilterExpression: {revoked_at: null}`; `{researcher_id: 1, revoked_at: 1}` | Proposed unimplemented indexes for active assignment check, owner assignment history for an owned project (active and revoked), and researcher's own active assignments; not separately owner-approved implementation details. |
| `uploads` | `{project_id: 1, uploaded_at: -1}`; `{package_json_sha256: 1, package_lock_sha256: 1}` | History/dedup reference. |
| `idempotency_keys` | `{owner_id: 1, route: 1, key: 1}` unique; `{expires_at: 1}` TTL | Approved D-P5-03 default 24h idempotent replay/conflict lookup (exact fields/indexes and expiration handling pending technical specification). |
| `assessment_jobs` | Proposed lease/status/stale-recovery indexes | Approved D-P5-09 durable queue with lease/heartbeat and stale-job recovery (exact fields and indexes pending technical specification). |
| `assessments` | `{assessment_id: 1}` unique; `{owner_id: 1, project_id: 1, created_at: -1}`; `{owner_id: 1, status: 1}` | Run lookup/history/job state. |
| `findings` | `{owner_id: 1, assessment_id: 1, approach: 1, rank: 1}` partial (`rank` not null); `{owner_id: 1, assessment_id: 1, tier: 1}`; `{owner_id: 1, assessment_id: 1, package_name: 1}` | Owner-scoped ranked tables/filter/search; null ranks handled separately in `unranked_or_excluded`. |
| `sensitivity_runs` | `{owner_id: 1, assessment_id: 1}` unique (one per assessment) | Owner-scoped SA view lookup. |
| `artifacts` | `{sha256: 1}` unique; `{owner_id: 1, assessment_id: 1, kind: 1}` | Artifact integrity and scoped lookup. |
| `research_overview` | `{phase: 1, updated_at: -1}` | Curated read-only summaries. |
| `audit_logs` | `{owner_id: 1, created_at: -1}`; `{request_id: 1}` | Proposed audit queries; approved D-P5-08 visibility and 365-day default retention (exact schema/indexes/hash-chain fields pending technical specification). |

## 3. PyMongo Access Rules
- Every protected project, assessment, comparison and artifact request verifies ownership or an active `project_assignments` record (`revoked_at` is null, `scope: "read_only"`) against MongoDB (except auth/session and curated research overview reads); queries include `owner_id` (except auth/session and curated research overview reads). Every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner; researchers can view only their own active assignments and cannot access revoked assignments through their self-view. Researcher comparison queries authorize **both** project IDs and require both projects to belong to the same owner with active authorization; no cross-owner existence leaks. No raw user input in `$where` or unescaped regex.
- Assignment authority is **owner-only (approved D-P5-02 Option A and assignment-history clarification)**; no administrator grant path. Owners list active and revoked assignments for projects they own; revoked assignment records remain available in the owner's assignment history; researchers view only their own active assignments and cannot view other researchers' assignments or revoked assignments through their self-view. Proposed index/listing implementation details are not separately owner-approved. Revocation takes effect on the next protected request but does not terminate the researcher's entire login session; shared sensitive response caching is prohibited; authenticated project and artifact responses use `Cache-Control: no-store`; artifact downloads require fresh authorization on every request.
- Pydantic v2 models validate application payloads before insert; Mongo `_id` never exposed as an API identifier where `assessment_id`/UUID is used.
- On every authenticated request, check session idle (30 minutes) and absolute (7 days) expiration server-side and reject expired, consumed or revoked credentials even if MongoDB TTL cleanup has not yet occurred (approved D-P5-05; MongoDB TTL cleanup is not an authorization mechanism).
- **Canonical projection source and rebuild rule:** the immutable assessment result artifact (`assessments.result_ref`/`result_sha256`) is the single canonical source for `assessments.projections`, `findings` and `sensitivity_runs`. Derived projections are generated verbatim from that exact artifact and are rebuildable from it with no scoring, ranking, or severity recalculation; no second scoring implementation exists.
- Enforce the 8 MB BSON document target (16 MB hard MongoDB limit) before **every** insert/update, including `sensitivity_runs` (15 variants) and all relevant collections; oversized results and reports go to the artifact store with metadata/projections in MongoDB.
- Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, and `score: float | null` (including `score_a/b/c` and applicable breakdown fields where upstream is unavailable); never convert null to zero or `i + 1`; no client-side scoring, ranking, or severity recalculation.
- Assessments are append-only: no update to stored result metadata/reference after `completed`; retries create a new assessment document.
- Write concern `majority`; read concern `majority`; connection pooling with timeouts; least-privilege database user, TLS and encryption at rest (approved D-P5-10 Option A). MongoDB TTL cleanup is exclusively background data cleanup and never an authorization or credential-expiry mechanism; D-P5-05 server-side expiry checks remain authoritative. Physical hosting/topology, secret-rotation schedule/procedure, backup topology/frequency/recovery, trusted-proxy configuration/trust chain, exact network/firewall/DNS/deployment configuration and migration strategy remain subject to separate technical specification.

## 4. Artifact Store and Caching
- Immutable SHA-256-addressed store outside the web root for the **exact serialized `_jsonable` engine result**, generated reports, `package.json`, `package-lock.json`, OSV cache, and pinned OpenSSF snapshot; MongoDB stores `artifacts` metadata and internal references only.
- **Canonical serialization boundary:** at assessment completion, the engine adapter serializes `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, computes SHA-256 over those exact bytes, writes the immutable artifact, and records `result_ref`, `result_sha256`, `result_bytes`, and `result_media_type` in `assessments`. The immutable artifact is never modified, truncated, or reserialized after this boundary; it is the canonical source for all derived projections (§3).
- Artifact hash is verified before any download; raw artifact paths are never exposed to clients; downloads require fresh owner/active-assignment authorization on every request, `Cache-Control: no-store`, safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`) and bounded streaming. Large assessment responses return metadata plus an authorized artifact download link rather than embedding oversized results.
- Approved D-P5-04: dedicated local immutable SHA-256-addressed artifact store outside the web root; `package.json` ≤ 2 MB, `package-lock.json` ≤ 50 MB, report/download ≤ 100 MB; exact backend/location, retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**.
- Upload processing is memory- and size-bounded; archives, executables, symlinks and path traversal are rejected; no package installation or execution. Approved D-P5-11 website-only lexical duplicate-JSON-key pre-check before `validate_project_inputs` returns API-only `UPLOAD_DUPLICATE_JSON_KEY` `422` before upload hash deduplication and idempotency checks; `src/dep_risk/input_validation.py` and engine contracts are unchanged (S1 limitation at `input_validation.py:6-11`; parser carve-out and exact pre-check implementation remain **pending technical specification**).
- OSV response cache and pinned OpenSSF snapshot artefacts are stored with `assessment_timestamp`, `cache_policy`, and `snapshot_ref` for reproducibility; these are upstream reproducibility artifacts, not shared sensitive authenticated project/artifact responses (shared sensitive response caching prohibited under approved D-P5-02 Option A). Egress is allowlisted strictly to the OSV API and the pinned official OpenSSF `ossf/malicious-packages` codeload snapshot with no npm registry installation, package execution, external breached-password API or other unauthorized outbound service (approved D-P5-10 Option A); exact network/firewall/DNS/deployment configuration remains subject to separate technical specification; no malicious package execution.

## 5. Retention, Backup, and Privacy
- Hardened single-host/container deployment with encryption at rest for MongoDB, artifact store and backups, TLS in transit, secrets from environment variables or an approved secret manager, and a least-privilege dedicated MongoDB user (approved D-P5-10 Option A). Default-deny egress allowlisted strictly to the OSV API and the pinned official OpenSSF `ossf/malicious-packages` codeload snapshot; no npm registry installation, package execution, external breached-password API or other unauthorized outbound service. Shared sensitive authenticated-response caching remains prohibited and authenticated project, assessment, comparison and artifact responses continue to use `Cache-Control: no-store` (approved D-P5-02/D-P5-10). Physical hosting/topology, secret-rotation schedule/procedure, backup topology/frequency/recovery, trusted-proxy configuration/trust chain and exact network/firewall/DNS/deployment configuration remain subject to separate technical specification.
- Least-privilege database user dedicated to the website; credentials supplied through environment variables or an approved secret manager, never committed. Administrative break-glass access shall not permit assignment grants or access to raw project data; administrative operations remain restricted to metadata-only operational maintenance and shall not bypass owner-scoped authorization or expose protected project contents (approved D-P5-10 Option A).
- Minimal retention with user-initiated export/delete for projects/uploads while preserving immutable research-snapshot integrity and append-only, hash-chained audit integrity (approved D-P5-08 Option A: ordinary user-facing deletion does not silently rewrite or invalidate historical audit records); approved D-P5-04 requires that user-facing deletion must not rewrite or invalidate immutable research snapshots or append-only audit records; exact artifact retention periods, deletion semantics and interaction with immutable research retention remain **pending technical specification**, as do exact audit purge mechanism/retention exceptions under D-P5-08. Curated research summaries and immutable research data are never served from `evaluation/` as a website runtime source and are never touched by website deletion; research overview provenance labels and freshness timestamps are required.
- Audit logs are append-only and hash-chained with default 365-day retention and owner-approved incident hold (approved D-P5-08 Option A; exact schema, hash-chain construction/verification, verification frequency/integrity-failure handling, incident-hold procedure, purge mechanism/exceptions and admin metadata boundaries remain subject to separate technical specification); `ip_hash` uses HMAC-SHA-256 with a rotating secret (approved D-P5-10 Option A; schedule/procedure pending technical specification); passwords, raw reset tokens, session tokens and CSRF tokens are never logged, and reset-token hashes and session records are protected against unauthorized access (approved D-P5-05); secrets, credentials and raw package contents are redacted and never logged.
