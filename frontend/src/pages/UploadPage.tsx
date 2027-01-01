import { useState } from "react";
import { useParams } from "react-router-dom";
import { Panel } from "../components/ui/Panel";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { FormMessage } from "../components/forms/FormMessage";
import { PREVIEW_MODE } from "../api/config";

export function UploadPage() {
  const { projectId = "" } = useParams();
  const [pkg, setPkg] = useState<File | null>(null);
  const [lock, setLock] = useState<File | null>(null);
  const [message, setMessage] = useState<{ tone: "info" | "error" | "success"; text: string } | null>(null);

  function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!pkg || !lock) {
      setMessage({ tone: "error", text: "Select both package.json and package-lock.json." });
      return;
    }
    if (PREVIEW_MODE) {
      setMessage({ tone: "info", text: "MOCK ONLY: validation/upload not sent. Live upload uses POST /api/v1/projects/{project_id}/uploads (CSRF required) per contract; exact multipart field names are pending technical specification, so live submit is blocked here to avoid inventing request fields." });
      return;
    }
    setMessage({ tone: "error", text: "Live upload is blocked: Phase 5 REST contract documents the endpoint (POST /api/v1/projects/{project_id}/uploads) but does not specify multipart field names/payload schema. No request fields invented." });
  }

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Upload & Analyze</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Upload package manifests</h2>
        <p className="mt-1 text-sm text-text-secondary">Project: <span className="font-mono text-text-primary">{projectId || "—"}</span>. Server-side S1 validation only; no npm install/audit/execution.</p>
      </div>
      <MockDataBanner />
      <Panel title="Upload (contract-constrained)" subtitle="Approved endpoint: POST /api/v1/projects/{project_id}/uploads (CSRF). Accepts package.json + package-lock.json; D-P5-04 limits 2MB/50MB.">
        <form className="space-y-4" onSubmit={onSubmit}>
          {message ? <FormMessage tone={message.tone} message={message.text} /> : null}
          <label className="block text-sm"><span className="mb-1 block text-text-secondary">package.json (required)</span>
            <input className="block w-full text-sm text-text-secondary file:mr-3 file:rounded file:border file:border-border file:bg-elevated file:px-3 file:py-2 file:text-text-primary" type="file" accept=".json,application/json" onChange={(e) => setPkg(e.target.files?.[0] ?? null)} />
          </label>
          <label className="block text-sm"><span className="mb-1 block text-text-secondary">package-lock.json (required, v2/v3)</span>
            <input className="block w-full text-sm text-text-secondary file:mr-3 file:rounded file:border file:border-border file:bg-elevated file:px-3 file:py-2 file:text-text-primary" type="file" accept=".json,application/json" onChange={(e) => setLock(e.target.files?.[0] ?? null)} />
          </label>
          <div className="rounded-md border border-border bg-bg px-3 py-3 text-xs text-text-muted">
            <p>Safety: no package execution/install/remediation. Duplicate JSON-key pre-check (D-P5-11) and S1 validation are server-side. Exact upload response fields are rendered when returned by API.</p>
          </div>
          <button type="submit" className="rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:bg-accent-blue/90">Validate / Upload</button>
        </form>
      </Panel>
      <Panel title="Assessment submission" subtitle="Approved endpoint: POST /api/v1/projects/{project_id}/assessments (CSRF, owner-only).">
        <p className="text-sm text-text-secondary">Assessment start requires an existing upload and server-side orchestration. Contract does not specify request payload field names; live submission is blocked to avoid inventing fields. In preview, status flow is shown as mock on the Assessments/History pages.</p>
      </Panel>
    </div>
  );
}
