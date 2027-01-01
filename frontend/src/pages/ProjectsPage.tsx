import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { listProjects } from "../api/projects";
import { asArray, getId } from "../api/normalize";
import { MOCK_PROJECTS } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { Project } from "../api/types";

export function ProjectsPage() {
  const [items, setItems] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [usingMock, setUsingMock] = useState(PREVIEW_MODE);

  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) {
        setItems(MOCK_PROJECTS);
        setUsingMock(true);
        setLoading(false);
        return;
      }
      try {
        const data = await listProjects();
        if (!mounted) return;
        setItems(asArray<Project>(data));
        setUsingMock(false);
      } catch (err) {
        if (!mounted) return;
        setError(err instanceof ApiError ? err.message : "Unable to load projects.");
      } finally {
        if (mounted) setLoading(false);
      }
    }
    void load();
    return () => { mounted = false; };
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Projects</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Project inventory</h2>
        <p className="mt-1 text-sm text-text-secondary">Owner projects and active-assignment projects (server-authorized).</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      <Panel title="Projects" subtitle={usingMock ? "MOCK DATA (preview mode / no live API)." : "Live data from GET /api/v1/projects."}>
        {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
        {loading ? <LoadingBlock label="Loading data..." /> : null}
        {!loading && !error ? (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
              <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted">
                <tr><th scope="col" className="px-3 py-2">Name</th><th scope="col" className="px-3 py-2">Description</th><th scope="col" className="px-3 py-2">Tags</th><th scope="col" className="px-3 py-2">Updated</th><th scope="col" className="px-3 py-2">Action</th></tr>
              </thead>
              <tbody>
                {items.map((p) => {
                  const id = getId(p as Record<string, unknown>);
                  return (
                    <tr key={id || JSON.stringify(p)} className="border-b border-border/50 text-text-secondary">
                      <td className="px-3 py-3 text-text-primary"><Value value={p.name ?? null} /></td>
                      <td className="px-3 py-3"><Value value={p.description ?? null} /></td>
                      <td className="px-3 py-3"><Value value={Array.isArray(p.tags) ? p.tags.join(", ") : p.tags ?? null} /></td>
                      <td className="px-3 py-3 font-mono text-xs"><Value value={p.updated_at ?? p.created_at ?? null} /></td>
                      <td className="px-3 py-3">{id ? <Link className="text-accent-cyan hover:underline" to={`/projects/${encodeURIComponent(id)}`}>Open</Link> : <span className="text-text-muted">No id</span>}</td>
                    </tr>
                  );
                })}
                {items.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={5}>No projects returned.</td></tr> : null}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>
    </div>
  );
}
