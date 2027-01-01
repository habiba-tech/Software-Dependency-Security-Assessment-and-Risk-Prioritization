import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { getAssessmentSensitivity } from "../api/assessments";
import { asArray } from "../api/normalize";
import { MOCK_SENSITIVITY } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";

export function SensitivityPage() {
  const { assessmentId = "" } = useParams();
  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const usingMock = PREVIEW_MODE;
  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) { setItems(MOCK_SENSITIVITY as Record<string, unknown>[]); setLoading(false); return; }
      try { const data = await getAssessmentSensitivity(assessmentId); if (mounted) setItems(asArray<Record<string, unknown>>(data)); }
      catch (err) { if (mounted) setError(err instanceof ApiError ? err.message : "Unable to load sensitivity."); }
      finally { if (mounted) setLoading(false); }
    }
    void load(); return () => { mounted = false; };
  }, [assessmentId]);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Sensitivity (SA1-SA10)</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Sensitivity variants</h2>
        <p className="mt-1 text-sm text-text-secondary">Server-computed SA1–SA10 results from GET /api/v1/assessments/{'{id}'}/sensitivity. No client-side metric computation.</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      <Panel title="Variants" subtitle={usingMock ? "MOCK DATA" : "Live sensitivity data"}>
        {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
        {loading ? <LoadingBlock label="Loading data..." /> : null}
        {!loading && !error ? (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
              <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr><th scope="col" className="px-3 py-2">Variant</th><th scope="col" className="px-3 py-2">Analysis</th><th scope="col" className="px-3 py-2">Metrics (raw)</th></tr></thead>
              <tbody>
                {items.map((v, i) => (
                  <tr key={i} className="border-b border-border/50 text-text-secondary"><td className="px-3 py-2 font-mono text-xs text-text-primary"><Value value={v.variant_id ?? v.id ?? null} /></td><td className="px-3 py-2"><Value value={v.analysis ?? null} /></td><td className="px-3 py-2 font-mono text-xs break-all"><Value value={v.metrics ?? v} /></td></tr>
                ))}
                {items.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={3}>No sensitivity variants returned.</td></tr> : null}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>
    </div>
  );
}
