import { apiRequest } from "./client";
import { ENDPOINTS } from "./endpoints";
import type { Project } from "./types";

export function listProjects(): Promise<Project[] | { items?: Project[]; projects?: Project[] }> {
  return apiRequest(ENDPOINTS.projects, { method: "GET" });
}

export function getProject(projectId: string): Promise<Project> {
  return apiRequest<Project>(ENDPOINTS.project(projectId), { method: "GET" });
}
