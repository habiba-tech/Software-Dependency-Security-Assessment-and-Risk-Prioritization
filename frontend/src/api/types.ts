export type Role = "developer" | "researcher" | "admin";

export type User = {
  id: string;
  email: string;
  role: Role;
  display_name?: string;
};

export type ApiErrorEnvelope = {
  code: string;
  message: string;
  details?: Record<string, unknown>;
  request_id?: string;
};

export type RegisterRequest = { email: string; password: string; display_name?: string };
export type LoginRequest = { email: string; password: string };
export type PasswordResetRequest = { email: string };
export type PasswordResetConfirmRequest = { token: string; new_password: string };

// Server-computed/API response models are intentionally permissive and nullable-preserving.
// Do not compute scores/ranks client-side; render values as returned.
export type Project = {
  id?: string;
  _id?: string;
  project_id?: string;
  name?: string;
  description?: string;
  tags?: string[];
  created_at?: string;
  updated_at?: string;
  [key: string]: unknown;
};

export type UploadRecord = {
  id?: string;
  _id?: string;
  upload_id?: string;
  project_id?: string;
  validation_summary?: unknown;
  artifact_refs?: unknown;
  package_json_sha256?: string;
  package_lock_sha256?: string;
  created_at?: string;
  [key: string]: unknown;
};

export type AssessmentStatus = "queued" | "running" | "completed" | "failed" | "partial" | string;

export type AssessmentSummary = {
  id?: string;
  _id?: string;
  assessment_id?: string;
  project_id?: string;
  upload_id?: string;
  status?: AssessmentStatus;
  created_at?: string;
  assessment_timestamp?: string;
  engine_version?: string;
  snapshot_ref?: string;
  result_ref?: string;
  result_sha256?: string;
  result_bytes?: number;
  result_media_type?: string;
  projections?: unknown;
  [key: string]: unknown;
};

export type FindingRecord = {
  package_path?: string | null;
  package_name?: string | null;
  version?: string | null;
  directness?: string | null;
  environment?: string | null;
  s_sev?: number | null;
  severity_aggregate?: number | null;
  score?: number | null;
  score_a?: number | null;
  score_b?: number | null;
  score_c?: number | null;
  rank?: number | null;
  tier?: string | null;
  status?: string | null;
  reason?: string | null;
  evidence_status?: string | null;
  missing_severity_vuln_ids?: string[] | null;
  warnings?: unknown;
  [key: string]: unknown;
};

export type FindingsResponse = {
  items?: FindingRecord[];
  findings?: FindingRecord[];
  unranked_or_excluded?: FindingRecord[];
  total?: number;
  limit?: number;
  offset?: number | string;
  cursor?: string | null;
  [key: string]: unknown;
};

export type ScoresResponse = {
  tier_counts?: Record<string, number | null | undefined>;
  rankings?: FindingRecord[];
  ranked?: FindingRecord[];
  unranked_or_excluded?: FindingRecord[];
  [key: string]: unknown;
};

export type SensitivityVariant = {
  variant_id?: string;
  analysis?: string;
  metrics?: Record<string, unknown>;
  saturation?: unknown;
  exclusions?: unknown;
  [key: string]: unknown;
};

export type SensitivityResponse = {
  variants?: SensitivityVariant[];
  items?: SensitivityVariant[];
  [key: string]: unknown;
};

export type CompareRequest = {
  // Contract states POST /assessments/compare compares two completed assessments and authorizes both project IDs.
  // Exact payload field names are not specified in Phase 5 REST contract; UI blocks live submit unless provided by contract.
  [key: string]: unknown;
};
