# Phase 5 — MongoDB Collection and Index Design

## Status and Scope
- Design artifact only; no MongoDB instance, PyMongo code, index creation script, or dependency installation is part of Phase 5. All collection, field, and index designs below are **proposed**, not implemented.
- Database: **MongoDB**, accessed with **PyMongo** (owner decision; replaces all earlier SQLite assumptions).
- MongoDB has a **16 MB BSON document limit**. Never assume the complete serialized `_jsonable` engine output fits in one document; enforce a conservative **8 MB BSON document target** and store exact serialized engine results and generated reports as immutable artifacts outside the web root.
- All collections use owner-scoped authorization plus active-assignment checks for researcher reads; `src/dep_risk` remains standard-library-only and is never coupled to PyMongo.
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

### `sessions`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `user_id` | ObjectId | Ref `users._id`. |
| `token_hash` | string | SHA-256 of refresh/session token; unique index. |
| `expires_at` | UTC datetime | TTL index. |
| `created_at`, `revoked_at` | UTC datetime | Rotation/revocation. |
| `user_agent`, `ip_hash` | string | Optional minimal audit metadata. |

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
| `projections` | object | Bounded query projections (findings, sensitivity summary) derived verbatim from the artifact; no client-side recalculation. |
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
| `score`, `pre_cap_score` | float | Exact `ScoredFinding.to_dict()` fields; no recomputation. |
| `s_sev` | float \| null | Exact `ScoredFinding.s_sev`; nullable; never coerce null to `0`. |
| `tier`, `saturation` | string / bool | Exact engine tier and saturation flags. |
| `score_a`, `score_b`, `score_c`, `score_b_pre_cap`, `score_c_pre_cap` | float | Exact values; no recomputation. |
| `u_mal`, `u_ctx`, `w_directness`, `w_scope`, `w_depth`, `w_ctx_raw`, `x_ctx` | float | Exact breakdown. |
| `pre_cap_scores`, `capped_scores` | object | Exact dicts. |
| `explanation`, `evidence_status` | string / object | Exact engine text/status, preserving `unknown` vs `not_found_in_snapshot` vs confirmed findings. |
| `directness`, `environment`, `dependency_depth`, `verified_vulnerability_count` | string / int / string | Exact finding metadata. |
| `has_verified_vulnerability`, `has_confirmed_malicious`, `overall_vulnerability_status`, `overall_malicious_status`, `severity_status`, `missing_severity_vuln_ids`, `severity_placeholder_applied` | bool / string / string[] / bool | Exact preservation, including U1–U3 placeholders/warnings. |
| `unranked_or_excluded` | object[] | Bounded projection of `UnrankedFinding` entries with `severity_aggregate: float \| null`, `score: float \| null`, `status`, and `reason`; not ranked as `0`. |
| `raw_evidence_ref` | string | Pointer to the full raw finding in the immutable assessment result artifact. |

### `sensitivity_runs`
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `assessment_id`, `project_id`, `owner_id` | string / ObjectId | Scope. |
| `variants` | object[] | SA1–SA10 15 variant configurations, exact `variant_id`/metrics from `sensitivity.py`. |
| `unranked_or_excluded` | object[] | Exact `UnrankedFinding` entries with `severity_aggregate: float \| null` and `score: float \| null`; never coerced to zero or `i + 1`. |
| `metrics` | object | `compare_rankings` outputs: `Retention@5`, `HighRetention@5`, `MeanRankShift@5`, `MaxRankShift@5`, Spearman, Kendall tau-b, Jaccard, tier changes, saturation, exclusions. |
| `created_at` | UTC datetime | Timestamp. |

### `research_overview` (curated read-only researcher view)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `phase` | string | Preparation/experiment phase label. |
| `curated_summary` | object | Curated counts/status only; **never** verification evidence as final truth labels; no direct filesystem access to `evaluation/`. |
| `provenance_label`, `as_of` | string / UTC datetime | Curated-source provenance label and freshness timestamp. |
| `updated_at` | UTC datetime | Timestamp. |

### `artifacts` (artifact metadata; immutable)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `artifact_ref`, `sha256`, `size_bytes` | string / int | SHA-256-addressed immutable object outside the web root. |
| `kind` | enum | `assessment_result`, `report`, `upload_package_json`, `upload_package_lock`, `osv_cache`, `openssf_snapshot`. |
| `media_type` | string | e.g. `application/json`. |
| `assessment_id`, `project_id`, `owner_id` | string / ObjectId | Scope and traceability. |
| `created_at` | UTC datetime | Timestamp. |

### `project_assignments` (proposed researcher read-only assignments)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `project_id`, `owner_id`, `researcher_id` | ObjectId | Target project, owning developer, assigned researcher. |
| `granted_by`, `granted_at`, `revoked_at` | ObjectId / UTC datetime | Grant/revoke traceability. |
| `scope` | string | Fixed `"read_only"`; researchers cannot write or delete project resources. |
| `audit_note` | string | Human-readable reason/reference for audit log. |

Assignment authority is **owner-only, proposed pending final owner confirmation**; no silent administrator privileges. Revocation is enforced on subsequent access checks; cached-data revocation behaviour is **pending**.

### `idempotency_keys` (proposed)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `owner_id`, `route`, `key` | ObjectId / string | Unique composite key `(owner_id, route, key)`. |
| `request_hash` | string | Hash of normalized request payload for conflict detection. |
| `original_status`, `resource_id` | int / string | Original `201`/`202` response status and created resource reference. |
| `created_at`, `expires_at` | UTC datetime | TTL metadata; exact TTL is **pending owner decision**. |

### `audit_logs` (append-only)
| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key. |
| `request_id`, `user_id`, `owner_id` | string / ObjectId | Traceability. |
| `action`, `resource_type`, `resource_id` | string | e.g. `upload.create`, `assessment.start`, `project_assignment.grant|revoke`. |
| `status_code`, `error_code` | int / string | Sanitized outcome. |
| `created_at` | UTC datetime | Timestamp. |

## 2. Index Design
| Collection | Index | Purpose |
|---|---|---|
| `users` | `{email: 1}` unique | Login lookup. |
| `sessions` | `{token_hash: 1}` unique; `{expires_at: 1}` TTL | Session lookup/expiry. |
| `projects` | `{owner_id: 1, deleted_at: 1, updated_at: -1}` | Owner project list. |
| `project_assignments` | `{project_id: 1, researcher_id: 1}` unique where `revoked_at` is null; `{researcher_id: 1, revoked_at: 1}` | Active assignment check and researcher project list. |
| `uploads` | `{project_id: 1, uploaded_at: -1}`; `{package_json_sha256: 1, package_lock_sha256: 1}` | History/dedup reference. |
| `idempotency_keys` | `{owner_id: 1, route: 1, key: 1}` unique; `{expires_at: 1}` TTL | Idempotent replay/conflict lookup. |
| `assessments` | `{assessment_id: 1}` unique; `{owner_id: 1, project_id: 1, created_at: -1}`; `{owner_id: 1, status: 1}` | Run lookup/history/job state. |
| `findings` | `{owner_id: 1, assessment_id: 1, approach: 1, rank: 1}` partial (`rank` not null); `{owner_id: 1, assessment_id: 1, tier: 1}`; `{owner_id: 1, assessment_id: 1, package_name: 1}` | Owner-scoped ranked tables/filter/search; null ranks handled separately in `unranked_or_excluded`. |
| `sensitivity_runs` | `{owner_id: 1, assessment_id: 1}` unique (one per assessment) | Owner-scoped SA view lookup. |
| `artifacts` | `{sha256: 1}` unique; `{owner_id: 1, assessment_id: 1, kind: 1}` | Artifact integrity and scoped lookup. |
| `research_overview` | `{phase: 1, updated_at: -1}` | Curated read-only summaries. |
| `audit_logs` | `{owner_id: 1, created_at: -1}`; `{request_id: 1}` | Audit queries. |

## 3. PyMongo Access Rules
- Every query includes `owner_id` (except auth/curated research overview reads); researcher reads additionally require an active `project_assignments` record (`revoked_at` is null, `scope: "read_only"`). No raw user input in `$where` or unescaped regex.
- Assignment authority is **owner-only, proposed pending final owner confirmation**; revocation is enforced on subsequent access checks, and cached-data revocation behaviour is **pending**.
- Pydantic v2 models validate application payloads before insert; Mongo `_id` never exposed as an API identifier where `assessment_id`/UUID is used.
- Enforce the 8 MB BSON document target (16 MB hard MongoDB limit) before every insert/update; oversized results and reports go to the artifact store with metadata/projections in MongoDB.
- Preserve nullable `rank: int | null`, `s_sev: float | null`, `severity_aggregate: float | null`, `score: float | null`; never convert null to zero or `i + 1`; no client-side scoring, ranking, or severity recalculation.
- Assessments are append-only: no update to stored result metadata/reference after `completed`; retries create a new assessment document.
- Write concern `majority`; read concern `majority`; connection pooling with timeouts; `findings`/`sensitivity_runs` derived from the immutable artifact and rebuildable.

## 4. Artifact Store and Caching
- Immutable SHA-256-addressed store outside the web root for the **exact serialized `_jsonable` engine result**, generated reports, `package.json`, `package-lock.json`, OSV cache, and pinned OpenSSF snapshot; MongoDB stores `artifacts` metadata and references only.
- Never modify, truncate, or reserialize the original engine result when storing its artifact; compute SHA-256 over the exact stored bytes and record `result_ref`, `result_sha256`, `result_bytes`, and `result_media_type` in `assessments`.
- Large assessment responses return metadata plus an artifact download link rather than embedding oversized results.
- Artifact-store technology/location and final report/download size limits are **pending owner decisions**.
- OSV response cache and pinned OpenSSF snapshot artefacts are stored with `assessment_timestamp`, `cache_policy`, and `snapshot_ref` for reproducibility; no malicious package execution.

## 5. Retention, Backup, and Privacy
- Encryption at rest for MongoDB, artifact store, and backups; TLS in transit.
- Least-privilege database user dedicated to the website; credentials from environment/secret manager, never committed.
- Minimal retention with user-initiated export/delete for projects/uploads; curated research summaries and immutable research data are never served from `evaluation/` as a website runtime source and are never touched by website deletion.
- Audit logs and sessions have bounded retention; secrets and raw package contents are never logged.
