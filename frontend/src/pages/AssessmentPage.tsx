import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Value } from "../components/ui/Value";
import { getAssessment, getAssessmentStatus } from "../api/assessments";
import { getId } from "../api/normalize";
import { MOCK_ASSESSMENTS } from "../api/mock";
import { PREVIEW_MODE } from "../api/config";
import { ApiError } from "../api/errors";
import type { AssessmentSummary } from "../api/types";

const TERMINAL = new Set(["completed", "failed", "partial"]);

function tone(status: unknown): "success" | "warn" | "danger" | "neutral" {
  const s = String(status ?? "");
  if (s === "completed") return "success";
  if (s === "failed") return "danger";
  if (s === "queued" || s === "running" || s === "partial") return "warn";
  return "neutral";
}

export function AssessmentPage() {
  const { assessmentId = "" } = useParams();
  const [assessment, setAssessment] = useState<AssessmentSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [polling, setPolling] = useState(false);
  const usingMock = PREVIEW_MODE;

  useEffect(() => {
    let mounted = true;
    let timer: number | undefined;
    async function loadStatus() {
      if (PREVIEW_MODE) {
        setAssessment(MOCK_ASSESSMENTS.find((a) => getId(a as Record<string, unknown>) === assessmentId) ?? MOCK_ASSESSMENTS[0]);
        return;
      }
      try {
        const data = await getAssessmentStatus(assessmentId);
        if (!mounted) return;
        setAssessment(data);
        setError(null);
        const s = String((data as Record<string, unknown>).status ?? "");
        if (!TERMINAL.has(s)) {
          setPolling(true);
          timer = window.setTimeout(loadStatus, 3000);
        } else {
          setPolling(false);
          const full = await getAssessment(assessmentId);
          if (mounted) setAssessment(full);
        }
      } catch (err) {
        if (!mounted) return;
        setError(err instanceof ApiError ? err.message : "Unable to load assessment.");
        setPolling(false);
      }
    }
    void loadStatus();
    return () => { mounted = false; if (timer) window.clearTimeout(timer); };
  }, [assessmentId]);

  const status = assessment?.status ?? null;
  const id = getId((assessment ?? {}) as Record<string, unknown>) || assessmentId;

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Assessment</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Assessment status</h2>
        <p className="mt-1 text-sm text-text-secondary">Server-computed job state. Polling uses GET /api/v1/assessments/{'{id}'}/status (no client-side scoring).</p>
      </div>
      {usingMock ? <MockDataBanner /> : null}
      {error ? <p className="text-sm text-status-danger" role="alert">{error}</p> : null}
      <Panel title="Status" subtitle={usingMock ? "MOCK DATA (no live polling)" : polling ? "Polling every 3s until terminal state..." : "Live status loaded."} action={<StatusBadge label={String(status ?? "unknown")} tone={tone(status)} />}>
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          {["assessment_id", "project_id", "upload_id", "status", "created_at", "assessment_timestamp", "engine_version", "snapshot_ref", "result_sha256"].map((k) => (
            <div key={k}><dt className="text-text-muted">{k}</dt><dd className="mt-1 font-mono text-xs"><Value value={(assessment as Record<string, unknown> | null)?.[k] ?? (k === "assessment_id" ? id : null)} /></dd></div>
          ))}
        </dl>
      </Panel>
      <Panel title="Results" subtitle="Server-computed results only.">
        <div className="flex flex-wrap gap-3 text-sm">
          <Link className="rounded border border-border px-3 py-2 hover:border-accent-blue/40" to={`/assessments/${encodeURIComponent(id)}/findings`}>Findings</Link>
          <Link className="rounded border border-border px-3 py-2 hover:border-accent-blue/40" to={`/assessments/${encodeURIComponent(id)}/rankings`}>Risk Rankings (A/B/C)</Link>
          <Link className="rounded border border-border px-3 py-2 hover:border-accent-blue/40" to={`/assessments/${encodeURIComponent(id)}/sensitivity`}>Sensitivity (SA1-SA10)</Link>
          <Link className="rounded border border-border px-3 py-2 hover:border-accent-blue/40" to={`/assessments/${encodeURIComponent(id)}/report`}>Reports / Download</Link>
        </div>
        <p className="mt-4 text-xs text-text-muted">Null/unavailable/zero/unranked/excluded are preserved as returned by the engine/API; no client-side recomputation.</p>
      </Panel>
    </div>
  );
}
