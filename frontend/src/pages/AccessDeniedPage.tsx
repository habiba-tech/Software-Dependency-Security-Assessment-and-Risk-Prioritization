import { Link } from "react-router-dom";
import { Panel } from "../components/ui/Panel";

export function AccessDeniedPage() {
  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-status-danger">Access denied</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">Not authorized</h2>
        <p className="mt-1 text-sm text-text-secondary">Your account does not have permission to view this page.</p>
      </div>
      <Panel title="Authorization" subtitle="Server-side authorization remains authoritative.">
        <Link className="text-sm text-accent-cyan hover:underline" to="/">Return to overview</Link>
      </Panel>
    </div>
  );
}
