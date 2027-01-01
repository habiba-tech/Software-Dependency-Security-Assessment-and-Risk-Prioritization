import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { FormMessage } from "../components/forms/FormMessage";
import { listProjectAssessments } from "../api/assessments";
import { asArray, getId } from "../api/normalize";
import { MOCK_ASSESSMENTS } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { AssessmentSummary } from "../api/types";

export function HistoryPage() {
  const { projectId = "" } = useParams();
  const [items, setItems] = useState<AssessmentSummary[]>([]);
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const usingMock = PREVIEW_MODE;

  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) { setItems(MOCK_ASSESSMENTS.filter((x) => x.project_id === projectId || projectId === "proj_demo_001")); return; }
      try { const data = await listProjectAssessments(projectId); if (mounted) setItems(asArray<AssessmentSummary>(data)); }
      catch (err) { if (mounted) setError(err instanceof ApiError ? err.message : "Unable to load history."); }
    }
    void load(); return () => { mounted = false; };
  }, [projectId]);

  function onCompare(e: React.FormEvent) {
    e.preventDefault();
    if (!a || !b || a === b) { setMsg("Select two different completed assessments."); return; }
    if (PREVIEW_MODE) { setMsg("MOCK ONLY: comparison not executed. Live compare uses POST /api/v1/assessments/compare (CSRF) with server-side authorization of both project IDs; exact request payload field names are not specified in the Phase 5 REST contract, so live submit is blocked to avoid inventing fields."); return; }
    setMsg("Live compare blocked: contract defines POST /api/v1/assessments/compare but exact request field names are not specified; no fields invented.");
  }

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">History & Compare</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Assessment history</h2>
        <p className="mt-1 text-sm text-text-secondary">Project assessments (server-authorized). Compare requires same-owner active authorization per D-P5-02.</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      <Panel title="Assessment history" subtitle={usingMock ? "MOCK DATA" : "GET /api/v1/projects/{project_id}/assessments"}>
        {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
            <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr><th scope="col" className="px-3 py-2">ID</th><th scope="col" className="px-3 py-2">Status</th><th scope="col" className="px-3 py-2">Created</th><th scope="col" className="px-3 py-2">Engine/Snapshot</th><th scope="col" className="px-3 py-2">Open</th></tr></thead>
            <tbody>
              {items.map((it) => { const id = getId(it as Record<string, unknown>); return (
                <tr key={id} className="border-b border-border/50 text-text-secondary"><td className="px-3 py-2 font-mono text-xs text-text-primary"><Value value={id} /></td><td className="px-3 py-2"><Value value={it.status ?? null} /></td><td className="px-3 py-2 font-mono text-xs"><Value value={it.created_at ?? null} /></td><td className="px-3 py-2 font-mono text-xs"><Value value={it.engine_version ?? null} /> / <Value value={it.snapshot_ref ?? null} /></td><td className="px-3 py-2">{id ? <Link className="text-accent-cyan hover:underline" to={`/assessments/${encodeURIComponent(id)}`}>Open</Link> : null}</td></tr>
              ); })}
              {items.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={5}>No assessments returned.</td></tr> : null}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel title="Compare assessments" subtitle="POST /api/v1/assessments/compare (CSRF). Server authorizes both project IDs; no cross-owner leaks.">
        {msg ? <div className="mb-4"><FormMessage tone="info" message={msg} /></div> : null}
        <form className="grid gap-3 sm:grid-cols-3" onSubmit={onCompare}>
          <label className="text-sm"><span className="mb-1 block text-text-secondary">Assessment A</span><select className="w-full rounded border border-border bg-bg px-3 py-2" value={a} onChange={(e)=>setA(e.target.value)}><option value="">Select</option>{items.map((it)=>{const id=getId(it as Record<string,unknown>); return <option key={id} value={id}>{id}</option>;})}</select></label>
          <label className="text-sm"><span className="mb-1 block text-text-secondary">Assessment B</span><select className="w-full rounded border border-border bg-bg px-3 py-2" value={b} onChange={(e)=>setB(e.target.value)}><option value="">Select</option>{items.map((it)=>{const id=getId(it as Record<string,unknown>); return <option key={id} value={id}>{id}</option>;})}</select></label>
          <div className="flex items-end"><button type="submit" className="rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white">Compare</button></div>
        </form>
      </Panel>
    </div>
  );
}
