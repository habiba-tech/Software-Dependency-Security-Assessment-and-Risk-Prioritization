import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Value } from "../components/ui/Value";
import { getAssessmentScores } from "../api/assessments";
import { asArray } from "../api/normalize";
import { MOCK_FINDINGS_RANKED } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { FindingRecord, ScoresResponse } from "../api/types";

export function RankingsPage() {
  const { assessmentId = "" } = useParams();
  const [approach, setApproach] = useState<"A" | "B" | "C">("C");
  const [data, setData] = useState<ScoresResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const usingMock = PREVIEW_MODE;

  useEffect(() => {
    let mounted = true;
    async function load() {
      if (PREVIEW_MODE) { setData({ rankings: MOCK_FINDINGS_RANKED, unranked_or_excluded: MOCK_FINDINGS_RANKED.filter(f => f.rank === null), tier_counts: { Critical: 1, High: 1, Medium: 0, Low: 0, None: 0 } }); setLoading(false); return; }
      try {
        const r = await getAssessmentScores(assessmentId);
        if (!mounted) return;
        setData(r);
      } catch (err) {
        if (!mounted) return;
        setError(err instanceof ApiError ? err.message : "Unable to load rankings.");
      } finally { if (mounted) setLoading(false); }
    }
    void load();
    return () => { mounted = false; };
  }, [assessmentId]);

  const ranked = asArray<FindingRecord>(data?.rankings ?? data?.ranked ?? (usingMock ? MOCK_FINDINGS_RANKED : []));
  const unranked = asArray<FindingRecord>(data?.unranked_or_excluded ?? []);
  const scoreKey = approach === "A" ? "score_a" : approach === "B" ? "score_b" : "score_c";

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Risk Rankings (A/B/C)</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Server-computed rankings</h2>
        <p className="mt-1 text-sm text-text-secondary">Values rendered from API engine outputs only. No client-side scoring/ranking.</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      <Panel title="Approach selection" subtitle="Display selects which server-computed score column to show." action={
        <div className="flex gap-2">{(["A","B","C"] as const).map((a) => <button key={a} type="button" onClick={() => setApproach(a)} className={`rounded px-3 py-1 text-sm border ${approach===a?"border-accent-cyan text-accent-cyan bg-accent-cyan/10":"border-border text-text-secondary"}`}>{a}</button>)}</div>
      }>
        {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
        {loading ? <LoadingBlock label="Loading data..." /> : null}
        {!loading && !error ? (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
              <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr><th scope="col" className="px-3 py-2">Rank</th><th scope="col" className="px-3 py-2">Package</th><th scope="col" className="px-3 py-2">Score {approach}</th><th scope="col" className="px-3 py-2">Tier</th><th scope="col" className="px-3 py-2">S_sev</th></tr></thead>
              <tbody>
                {ranked.map((f, i) => (
                  <tr key={i} className="border-b border-border/50 text-text-secondary">
                    <td className="px-3 py-2 font-mono text-xs">{f.rank === null ? <span className="text-status-warn">unranked (null)</span> : <Value value={f.rank} />}</td>
                    <td className="px-3 py-2 font-mono text-xs text-text-primary"><Value value={f.package_path ?? f.package_name ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs"><Value value={(f as Record<string, unknown>)[scoreKey] ?? f.score ?? null} /></td>
                    <td className="px-3 py-2"><Value value={f.tier ?? null} /></td>
                    <td className="px-3 py-2 font-mono text-xs">{f.s_sev === null ? <span className="text-text-muted">— (null)</span> : <Value value={f.s_sev} />}</td>
                  </tr>
                ))}
                {ranked.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={5}>No ranked entries returned.</td></tr> : null}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>
      <Panel title="Unranked / Excluded" subtitle="Preserved separately (never coerced to zero/ranked).">
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Data table</caption>
            <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted"><tr><th scope="col" className="px-3 py-2">Package</th><th scope="col" className="px-3 py-2">Status</th><th scope="col" className="px-3 py-2">Reason</th><th scope="col" className="px-3 py-2">Severity/Score</th></tr></thead>
            <tbody>
              {unranked.map((f, i) => (<tr key={i} className="border-b border-border/50 text-text-secondary"><td className="px-3 py-2 font-mono text-xs"><Value value={f.package_path ?? f.package_name ?? null} /></td><td className="px-3 py-2"><Value value={f.status ?? null} /></td><td className="px-3 py-2"><Value value={f.reason ?? null} /></td><td className="px-3 py-2 font-mono text-xs">s_sev=<Value value={f.s_sev ?? null} /> score=<Value value={f.score ?? null} /></td></tr>))}
              {unranked.length === 0 ? <tr><td className="px-3 py-4 text-text-muted" colSpan={4}>No unranked/excluded entries returned.</td></tr> : null}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
