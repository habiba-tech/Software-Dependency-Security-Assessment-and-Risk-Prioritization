import type { AssessmentSummary, FindingRecord, Project, UploadRecord } from "./types";

export const MOCK_PROJECTS: Project[] = [
  { id: "proj_demo_001", name: "web-app (MOCK)", description: "Demo project for UI preview only.", tags: ["demo", "npm"], updated_at: "2027-01-01T10:00:00Z", created_at: "2026-12-20T10:00:00Z" },
  { id: "proj_demo_002", name: "api-service (MOCK)", description: "Second demo project.", tags: ["demo"], updated_at: "2026-12-31T09:00:00Z", created_at: "2026-12-21T10:00:00Z" },
];

export const MOCK_UPLOADS: UploadRecord[] = [
  { id: "upl_demo_001", project_id: "proj_demo_001", package_json_sha256: "sha256:mock-pkgjson", package_lock_sha256: "sha256:mock-pkglock", created_at: "2027-01-01T09:55:00Z", validation_summary: { status: "valid (MOCK)", lockfile_version: 3, notes: "Mock validation summary; real summary comes from server S1." } },
];

export const MOCK_ASSESSMENTS: AssessmentSummary[] = [
  { id: "asm_demo_001", project_id: "proj_demo_001", upload_id: "upl_demo_001", status: "completed", created_at: "2027-01-01T10:12:00Z", assessment_timestamp: "2027-01-01T10:12:05Z", engine_version: "S0-S5 (mock)", snapshot_ref: "mock-snapshot", result_sha256: "sha256:mock-result" },
  { id: "asm_demo_002", project_id: "proj_demo_001", upload_id: "upl_demo_001", status: "running", created_at: "2027-01-01T11:00:00Z" },
];

export const MOCK_FINDINGS_RANKED: FindingRecord[] = [
  { rank: 1, package_path: "pkg-a>lodash (MOCK)", version: "4.17.20", directness: "transitive", environment: "prod", score_a: 9.1, score_b: 8.8, score_c: 9.4, tier: "Critical", s_sev: 9.8, evidence_status: "confirmed (mock)", status: "ranked" },
  { rank: 2, package_path: "minimist (MOCK)", version: "1.2.5", directness: "direct", environment: "prod", score_a: 7.2, score_b: 7.0, score_c: 7.5, tier: "High", s_sev: 7.5, evidence_status: "confirmed (mock)", status: "ranked" },
  { rank: null, package_path: "unknown-pkg (MOCK)", version: "0.0.1", directness: "direct", environment: "dev", score_a: null, score_b: null, score_c: null, tier: null, s_sev: null, severity_aggregate: null, score: null, evidence_status: "unknown (mock)", status: "unranked_or_excluded", reason: "missing severity (mock)" },
];

export const MOCK_SENSITIVITY = [
  { variant_id: "SA1 (MOCK)", analysis: "baseline (mock)", metrics: { "Retention@5": 1.0, "MeanRankShift@5": 0.0 } },
  { variant_id: "SA2 (MOCK)", analysis: "severity weight (mock)", metrics: { "Retention@5": 0.8, "MeanRankShift@5": 1.2 } },
];
