# Phase 5 — MongoDB Collection and Index Design

## Status and Scope
- Design artifact only; no MongoDB instance, PyMongo code, index creation script, or dependency installation is part of Phase 5. All collection, field, and index designs below are **proposed**, not implemented. Phase 5 remains `PENDING APPROVAL`.
- Owner decisions: **D-P5-01 — Authentication Architecture: APPROVED — Option B (server-side MongoDB sessions)**; **D-P5-02 — Researcher Assignment Authority and Cache Revocation: APPROVED — Option A, including the approved owner assignment-history visibility clarification**; D-P5-03–D-P5-12 remain **PENDING OWNER APPROVAL** (see `PHASE5_WEBSITE_ARCHITECTURE.md` §11).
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
| `password_hash` | string | Argon2id or bcrypt; never plaintext. |
| `role` | enum | `developer`, `researcher`, `admin`. |
| `display_name` | string | Optional. |
| `created_at`, `updated_at` | UTC datetime | Timestamps. |
| `disabled` | boolean | Soft deactivation. |

Password-change, failed-login/lockout and breached-password policy fields are subject to **pending decisions D-P5-05 and D-P5-07**; no approval is implied.

### `sessions` (approved D-P5-01 Option B — server-side sessions)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `user_id` | ObjectId | Ref `users._id`. |
| `token_hash` | string | SHA-256 of the opaque server-side session cookie token; unique index. No JWT or refresh token. |
| `csrf_token_hash` | string | Hash of the CSRF token bound to this session for cookie-authenticated state-changing requests (CSRF strategy detail pending under D-P5-05). |
| `expires_at` | UTC datetime | TTL index; idle/absolute expiry and cleanup behaviour pending under D-P5-05/D-P5-10. |
| `created_at`, `rotated_at`, `revoked_at`, `last_seen_at` | UTC datetime | Session rotation (login/logout/password change), fixation protection, server-side revocation and activity audit. |
| `user_agent`, `ip_hash` | string | Optional minimal audit metadata; `ip_hash` salting pending under D-P5-10. |

### `password_reset_tokens` (proposed; detailed lifecycle pending D-P5-05)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `user_id` | ObjectId | Ref `users._id`. |
| `token_hash` | string | Securely hashed single-use token (never plaintext); unique index. |
| `created_at`, `used_at`, `expires_at` | UTC datetime | Short-lived token lifecycle; `expires_at` TTL index. |
| `request_id` | string | Audit traceability. |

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

### `idempotency_keys` (proposed)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `owner_id`, `route`, `key` | ObjectId / string | Unique composite key `(owner_id, route, key)`. |
| `request_hash` | string | Hash of normalized request payload for conflict detection. |
| `original_status`, `resource_id` | int / string | Original `201`/`202` response status and created resource reference. |
| `created_at`, `expires_at` | UTC datetime | TTL metadata; exact TTL and request-equality rules are **pending under D-P5-03**. |

### `audit_logs` (append-only)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `request_id`, `user_id`, `owner_id` | string / ObjectId | Traceability. |
| `action`, `resource_type`, `resource_id` | string | e.g. `upload.create`, `assessment.start`, `project_assignment.grant|revoke`. |
| `status_code`, `error_code` | int / string | Sanitized outcome. |
| `created_at` | UTC datetime | Timestamp. |

Append-only with bounded retention and tamper protection (**D-P5-08** pending); redact credentials, session/CSRF/password-reset tokens and sensitive raw package contents.

## 2. Index Design
| Collection | Index | Purpose |
|---|---|---|
| `users` | `{email: 1}` unique | Login lookup. |
| `sessions` | `{token_hash: 1}` unique; `{expires_at: 1}` TTL | Approved Option B server-side session lookup/expiry; TTL cleanup behaviour pending under D-P5-05/D-P5-10. |
| `password_reset_tokens` | `{token_hash: 1}` unique; `{user_id: 1}`; `{expires_at: 1}` TTL | Single-use short-lived hashed reset tokens (lifecycle pending under D-P5-05). |
| `projects` | `{owner_id: 1, deleted_at: 1, updated_at: -1}` | Owner project list. |
| `project_assignments` | `{project_id: 1, researcher_id: 1}` unique with `partialFilterExpression: {revoked_at: null}`; `{researcher_id: 1, revoked_at: 1}` | Proposed unimplemented indexes for active assignment check, owner assignment history for an owned project (active and revoked), and researcher's own active assignments; not separately owner-approved implementation details. |
| `uploads` | `{project_id: 1, uploaded_at: -1}`; `{package_json_sha256: 1, package_lock_sha256: 1}` | History/dedup reference. |
| `idempotency_keys` | `{owner_id: 1, route: 1, key: 1}` unique; `{expires_at: 1}` TTL | Idempotent replay/conflict lookup (TTL pending under D-P5-03). |
| `assessments` | `{assessment_id: 1}` unique; `{owner_id: 1, project_id: 1, created_at: -1}`; `{owner_id: 1, status: 1}` | Run lookup/history/job state. |
| `findings` | `{owner_id: 1, assessment_id: 1, approach: 1, rank: 1}` partial (`rank` not null); `{owner_id: 1, assessment_id: 1, tier: 1}`; `{owner_id: 1, assessment_id: 1, package_name: 1}` | Owner-scoped ranked tables/filter/search; null ranks handled separately in `unranked_or_excluded`. |
| `sensitivity_runs` | `{owner_id: 1, assessment_id: 1}` unique (one per assessment) | Owner-scoped SA view lookup. |
| `artifacts` | `{sha256: 1}` unique; `{owner_id: 1, assessment_id: 1, kind: 1}` | Artifact integrity and scoped lookup. |
| `research_overview` | `{phase: 1, updated_at: -1}` | Curated read-only summaries. |
| `audit_logs` | `{owner_id: 1, created_at: -1}`; `{request_id: 1}` | Audit queries. |

## 3. PyMongo Access Rules
- Every protected project, assessment, comparison and artifact request verifies ownership or an active `project_assignments` record (`revoked_at` is null, `scope: "read_only"`) against MongoDB (except auth/session and curated research overview reads); queries include `owner_id` (except auth/session and curated research overview reads). Every assignment-history request verifies project ownership against MongoDB and must not expose information belonging to another project owner; researchers can view only their own active assignments and cannot access revoked assignments through their self-view. Researcher comparison queries authorize **both** project IDs and require both projects to belong to the same owner with active authorization; no cross-owner existence leaks. No raw user input in `$where` or unescaped regex.
- Assignment authority is **owner-only (approved D-P5-02 Option A and assignment-history clarification)**; no administrator grant path. Owners list active and revoked assignments for projects they own; revoked assignment records remain available in the owner's assignment history; researchers view only their own active assignments and cannot view other researchers' assignments or revoked assignments through their self-view. Proposed index/listing implementation details are not separately owner-approved. Revocation takes effect on the next protected request but does not terminate the researcher's entire login session; shared sensitive response caching is prohibited; authenticated project and artifact responses use `Cache-Control: no-store`; artifact downloads require fresh authorization on every request.
- Pydantic v2 models validate application payloads before insert; Mongo `_id` never exposed as an API identifier where `assessment_id`/UUID is used.
- **Canonical projection source and rebuild rule:** the immutable assessment result artifact (`assessments.result_ref`/`result_sha256`) is the single canonical source for `assessments.projections`, `findings` and `sensitivity_runs`. Derived projections are generated verbatim from that exact artifact and are rebuildable from it with no scoring, ranking, or severity recalculation; no second scoring implementation exists.
- Enforce the 8 MB BSON document target (16 MB hard MongoDB limit) before **every** insert/update, including `sensitivity_runs` (15 variants) and all relevant collections; oversized results and reports go to the artifact store with metadata/projections in MongoDB.
- Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, and `score: float | null` (including `score_a/b/c` and applicable breakdown fields where upstream is unavailable); never convert null to zero or `i + 1`; no client-side scoring, ranking, or severity recalculation.
- Assessments are append-only: no update to stored result metadata/reference after `completed`; retries create a new assessment document.
- Write concern `majority`; read concern `majority`; connection pooling with timeouts; least-privilege database user, TLS, encryption at rest, and migration/deployment strategy **pending under D-P5-10**.

## 4. Artifact Store and Caching
- Immutable SHA-256-addressed store outside the web root for the **exact serialized `_jsonable` engine result**, generated reports, `package.json`, `package-lock.json`, OSV cache, and pinned OpenSSF snapshot; MongoDB stores `artifacts` metadata and internal references only.
- **Canonical serialization boundary:** at assessment completion, the engine adapter serializes `_jsonable(pipeline.assess_dependencies(...))` once to exact bytes, computes SHA-256 over those exact bytes, writes the immutable artifact, and records `result_ref`, `result_sha256`, `result_bytes`, and `result_media_type` in `assessments`. The immutable artifact is never modified, truncated, or reserialized after this boundary; it is the canonical source for all derived projections (§3).
- Artifact hash is verified before any download; raw artifact paths are never exposed to clients; downloads require fresh owner/active-assignment authorization on every request, `Cache-Control: no-store`, safe headers (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`) and bounded streaming. Large assessment responses return metadata plus an authorized artifact download link rather than embedding oversized results.
- Artifact-store technology/location and final report/download size limits are **pending owner decisions under D-P5-04**.
- Upload processing is memory- and size-bounded; archives, executables, symlinks and path traversal are rejected; no package installation or execution. Duplicate JSON-key handling follows S1 (`input_validation.py:6-11`); any lexical pre-check is **pending under D-P5-11**.
- OSV response cache and pinned OpenSSF snapshot artefacts are stored with `assessment_timestamp`, `cache_policy`, and `snapshot_ref` for reproducibility; these are upstream reproducibility artifacts, not shared sensitive authenticated project/artifact responses (shared sensitive response caching prohibited under approved D-P5-02 Option A). Egress is allowlisted to OSV and the pinned OpenSSF codeload source (**D-P5-10** pending); no malicious package execution.

## 5. Retention, Backup, and Privacy
- Encryption at rest for MongoDB, artifact store, and backups; TLS in transit; egress allowlist restricted to OSV and pinned OpenSSF codeload (**D-P5-10** pending).
- Least-privilege database user dedicated to the website; credentials from environment/secret manager, never committed; administrative break-glass access is **pending under D-P5-10**.
- Minimal retention with user-initiated export/delete for projects/uploads; interaction with immutable artifact, audit and research retention is **pending under D-P5-04/D-P5-08**. Curated research summaries and immutable research data are never served from `evaluation/` as a website runtime source and are never touched by website deletion; research overview provenance labels and freshness timestamps are required.
- Audit logs and sessions have bounded retention with tamper protection (**D-P5-08** pending); `ip_hash` is salted (**D-P5-10** pending); secrets, credentials, session/CSRF/password-reset tokens and raw package contents are redacted and never logged.
