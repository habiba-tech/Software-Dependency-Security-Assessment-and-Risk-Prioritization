import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { getAssessmentFindings } from "../api/assessments";
import { asArray } from "../api/normalize";
import { MOCK_FINDINGS_RANKED } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { FindingRecord } from "../api/types";

export function FindingsPage() {
  const { assessmentId = "" } = useParams();
  const [approach, setApproach] = useState<"A" | "B" | "C">("C");
  const [items, setItems] = useState<FindingRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const usingMock = PREVIEW_MODE;

  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) { setItems(MOCK_FINDINGS_RANKED); setLoading(false); return; }
      setLoading(true);
      try {
        const data = await getAssessmentFindings(assessmentId, approach);
        if (!mounted) return;
        const obj = data as Record<string, unknown>;
        setItems(asArray<FindingRecord>(data).length ? asArray<FindingRecord>(data) : asArray<FindingRecord>(obj.findings ?? obj.items));
        setError(null);
      } catch (err) {
        if (!mounted) return;
        setError(err instanceof ApiError ? err.message : "Unable to load findings.");
      } finally {
        if (mounted) setLoading(false);
      }
    }
    void load();
    return () => { mounted = false; };
  }, [assessmentId, approach]);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Findings</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Finding-level results</h2>
        <p className="mt-1 text-sm text-text-secondary">Server-computed findings from GET /api/v1/assessments/{'{id}'}/findings. Null/unranked/excluded preserved.</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      <Panel title="Findings" subtitle={usingMock ? "MOCK DATA" : `Live findings (approach ${approach})`} action={
        <label className="text-xs text-text-secondary">Approach
          <select className="ml-2 rounded border border-border bg-bg px-2 py-1 text-text-primary" value={approach} onChange={(e) => setApproach(e.target.value as "A"|"B"|"C")}>
            <option value="A">A</option><option value="B">B</option><option value="C">C</option>
          </select>
        </label>
      }>
        {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
        {loading ? <LoadingBlock label="Loading data..." /> : null}
        {!loading && !error ? (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
              <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr>
                <th scope="col" className="px-3 py-2">Rank</th><th scope="col" className="px-3 py-2">Package path</th><th scope="col" className="px-3 py-2">Version</th><th scope="col" className="px-3 py-2">Score A</th><th scope="col" className="px-3 py-2">Score B</th><th scope="col" className="px-3 py-2">Score C</th><th scope="col" className="px-3 py-2">S_sev</th><th scope="col" className="px-3 py-2">Tier</th><th scope="col" className="px-3 py-2">Status</th>
              </tr></thead>
              <tbody>
                {items.map((f, i) => (
                  <tr key={`${String(f.package_path ?? i)}-${i}`} className="border-b border-border/50 text-text-secondary">
                    <td className="px-3 py-2 font-mono text-xs">{f.rank === null ? <span className="text-status-warn">unranked (null)</span> : <Value value={f.rank ?? null} />}</td>
                    <td className="px-3 py-2 font-mono text-xs text-text-primary"><Value value={f.package_path ?? f.package_name ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs"><Value value={f.version ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs"><Value value={f.score_a ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs"><Value value={f.score_b ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs"><Value value={f.score_c ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs">{f.s_sev === null ? <span className="text-text-muted">— (unknown/not available)</span> : <Value value={f.s_sev} />}</td>
                    <td className="px-3 py-2"><Value value={f.tier ?? null} /></td>
                    <td className="px-3 py-2"><Value value={f.status ?? f.evidence_status ?? null} /></td>
                  </tr>
                ))}
                {items.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={9}>No findings returned.</td></tr> : null}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>
    </div>
  );
}
