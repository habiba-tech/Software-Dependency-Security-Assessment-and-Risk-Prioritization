import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { getProject } from "../api/projects";
import { listProjectAssessments } from "../api/assessments";
import { asArray, getId } from "../api/normalize";
import { MOCK_ASSESSMENTS, MOCK_PROJECTS } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { AssessmentSummary, Project } from "../api/types";

export function ProjectDetailPage() {
  const { projectId = "" } = useParams();
  const [project, setProject] = useState<Project | null>(null);
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const usingMock = PREVIEW_MODE;

  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) {
        setProject(MOCK_PROJECTS.find((p) => getId(p as Record<string, unknown>) === projectId) ?? MOCK_PROJECTS[0]);
        setAssessments(MOCK_ASSESSMENTS.filter((a) => a.project_id === projectId || projectId === "proj_demo_001"));
        setLoading(false);
        return;
      }
      try {
        const [p, a] = await Promise.all([getProject(projectId), listProjectAssessments(projectId)]);
        if (!mounted) return;
        setProject(p);
        setAssessments(asArray<AssessmentSummary>(a));
      } catch (err) {
        if (!mounted) return;
        setError(err instanceof ApiError ? err.message : "Unable to load project.");
      } finally {
        if (mounted) setLoading(false);
      }
    }
    void load();
    return () => { mounted = false; };
  }, [projectId]);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Project detail</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary"><Value value={project?.name ?? projectId} /></h2>
        <p className="mt-1 text-sm text-text-secondary">Project metadata and assessment history (server-authorized).</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
      {loading ? <LoadingBlock label="Loading data..." /> : null}
      {!loading && !error ? (
        <>
          <Panel title="Project metadata" subtitle={usingMock ? "MOCK DATA" : "GET /api/v1/projects/{project_id}"}>
            <dl className="grid gap-3 text-sm sm:grid-cols-2">
              {["id", "name", "description", "tags", "created_at", "updated_at"].map((k) => (
                <div key={k}><dt className="text-text-muted">{k}</dt><dd className="mt-1"><Value value={(project as Record<string, unknown> | null)?.[k] ?? (k === "id" ? projectId : null)} /></dd></div>
              ))}
            </dl>
            <div className="mt-4 flex flex-wrap gap-3 text-sm">
              <Link className="rounded border border-border px-3 py-2 text-text-secondary hover:text-text-primary" to={`/projects/${encodeURIComponent(projectId)}/upload`}>Upload & Analyze</Link>
              <Link className="rounded border border-border px-3 py-2 text-text-secondary hover:text-text-primary" to={`/projects/${encodeURIComponent(projectId)}/history`}>History & Compare</Link>
            </div>
          </Panel>
          <Panel title="Assessments" subtitle={usingMock ? "MOCK DATA" : "GET /api/v1/projects/{project_id}/assessments"}>
            <div className="overflow-x-auto">
              <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
                <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr><th scope="col" className="px-3 py-2">Assessment</th><th scope="col" className="px-3 py-2">Status</th><th scope="col" className="px-3 py-2">Created</th><th scope="col" className="px-3 py-2">Action</th></tr></thead>
                <tbody>
                  {assessments.map((a) => {
                    const id = getId(a as Record<string, unknown>);
                    return (
                      <tr key={id} className="border-b border-border/50 text-text-secondary">
                        <td className="px-3 py-3 font-mono text-xs text-text-primary"><Value value={id} /></td>
                        <td className="px-3 py-3"><Value value={a.status ?? null} /></td>
                        <td className="px-3 py-3 font-mono text-xs"><Value value={a.created_at ?? a.assessment_timestamp ?? null} /></td>
                        <td className="px-3 py-3">{id ? <Link className="text-accent-cyan hover:underline" to={`/assessments/${encodeURIComponent(id)}`}>Open</Link> : null}</td>
                      </tr>
                    );
                  })}
                  {assessments.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={4}>No assessments returned.</td></tr> : null}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      ) : null}
    </div>
  );
}
