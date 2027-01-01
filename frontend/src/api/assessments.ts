import { apiRequest } from "./client";
import { ENDPOINTS } from "./endpoints";
import { API_BASE_PATH } from "./endpoints";
import { API_BASE_URL } from "./config";
import type { AssessmentSummary, FindingsResponse, ScoresResponse, SensitivityResponse, UploadRecord } from "./types";

export function listProjectAssessments(projectId: string): Promise<AssessmentSummary[] | { items?: AssessmentSummary[]; assessments?: AssessmentSummary[] }> {
  return apiRequest(ENDPOINTS.projectAssessments(projectId), { method: "GET" });
}

export function getAssessment(assessmentId: string): Promise<AssessmentSummary> {
  return apiRequest(ENDPOINTS.assessment(assessmentId), { method: "GET" });
}

export function getAssessmentStatus(assessmentId: string): Promise<AssessmentSummary> {
  return apiRequest(ENDPOINTS.assessmentStatus(assessmentId), { method: "GET" });
}

export function getAssessmentFindings(assessmentId: string, approach?: "A" | "B" | "C"): Promise<FindingsResponse | unknown[]> {
  const q = approach ? `?approach=${encodeURIComponent(approach)}` : "";
  return apiRequest(`${ENDPOINTS.assessmentFindings(assessmentId)}${q}`, { method: "GET" });
}

export function getAssessmentScores(assessmentId: string): Promise<ScoresResponse> {
  return apiRequest(ENDPOINTS.assessmentScores(assessmentId), { method: "GET" });
}

export function getAssessmentSensitivity(assessmentId: string): Promise<SensitivityResponse | unknown[]> {
  return apiRequest(ENDPOINTS.assessmentSensitivity(assessmentId), { method: "GET" });
}

export function getUpload(uploadId: string): Promise<UploadRecord> {
  return apiRequest(ENDPOINTS.upload(uploadId), { method: "GET" });
}

export function uploadProjectFiles(projectId: string, formData: FormData): Promise<UploadRecord> {
  // Contract specifies multipart upload of package.json + package-lock.json; exact field names are not stated.
  // We pass FormData through; browser sets multipart boundary. Field names must follow backend contract.
  return apiRequest(ENDPOINTS.projectUploads(projectId), { method: "POST", body: formData });
}

export function startAssessment(projectId: string, body: Record<string, unknown>): Promise<AssessmentSummary> {
  return apiRequest(ENDPOINTS.projectAssessments(projectId), { method: "POST", body });
}

export function compareAssessments(body: Record<string, unknown>): Promise<unknown> {
  // Contract requires two completed assessments + server-side project authorization checks.
  // Exact payload field names are pending in the REST doc; caller must provide documented fields.
  return apiRequest(ENDPOINTS.assessmentCompare, { method: "POST", body });
}

export function assessmentReportUrl(assessmentId: string): string {
  return `${API_BASE_URL}${API_BASE_PATH}${ENDPOINTS.assessmentReport(assessmentId)}`;
}
