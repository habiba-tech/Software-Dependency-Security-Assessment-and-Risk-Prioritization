import { useAuth } from "../../auth/useAuth";

export function ApiStatusBanner() {
  const { apiUnavailable, previewMode } = useAuth();
  if (previewMode) {
    return (
      <div className="mb-4 rounded-md border border-accent-blue/30 bg-accent-blue/10 px-4 py-3 text-sm text-text-secondary" role="status">
        <span className="font-semibold text-accent-blue">Preview mode:</span> Live API calls are disabled
        (<code className="text-xs">VITE_PREVIEW_MODE=true</code>). Authentication and data are not connected.
      </div>
    );
  }
  if (apiUnavailable) {
    return (
      <div className="mb-4 rounded-md border border-status-warn/30 bg-status-warn/10 px-4 py-3 text-sm text-status-warn" role="status">
        <span className="font-semibold">API unavailable:</span> The frontend could not reach the configured API.
        Confirm the backend server is running and <code className="text-xs">VITE_API_BASE_URL</code> is correct.
        No live data is shown.
      </div>
    );
  }
  return null;
}
