import { useParams } from "react-router-dom";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { PREVIEW_MODE } from "../api/config";
import { assessmentReportUrl } from "../api/assessments";

export function ReportPage() {
  const { assessmentId = "" } = useParams();
  const url = assessmentReportUrl(assessmentId);
  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Reports</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Report / artifact download</h2>
        <p className="mt-1 text-sm text-text-secondary">Downloads use GET /api/v1/assessments/{'{id}'}/report (fresh server authz, SHA-256 verified, no-store, safe headers per contract).</p>
      </div>
      {PREVIEW_MODE ? <MockDataBanner /> : null}
      <Panel title="Download" subtitle="Server-provided artifact only; no client-side report generation.">
        <p className="text-sm text-text-secondary">Assessment: <span className="font-mono text-text-primary">{assessmentId || "—"}</span></p>
        <div className="mt-4 flex flex-wrap gap-3">
          <a className={`rounded-md px-4 py-2 text-sm font-medium ${PREVIEW_MODE ? "cursor-not-allowed border border-border text-text-muted" : "bg-accent-blue text-white hover:bg-accent-blue/90"}`} href={PREVIEW_MODE ? undefined : url} onClick={(e) => { if (PREVIEW_MODE) e.preventDefault(); }} aria-disabled={PREVIEW_MODE}>
            Download report (live API)
          </a>
        </div>
        <p className="mt-4 text-xs text-text-muted">In normal mode this navigates to the approved report endpoint; the browser will include cookies (<code>credentials</code> apply to fetch/XHR; direct navigation relies on same-origin cookie). No artifact paths are exposed. In preview mode download is disabled to avoid fake/live errors.</p>
      </Panel>
    </div>
  );
}
