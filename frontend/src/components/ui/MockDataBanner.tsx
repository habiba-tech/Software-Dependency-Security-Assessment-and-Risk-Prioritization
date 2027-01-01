export function MockDataBanner() {
  return (
    <div
      className="rounded-md border border-status-warn/30 bg-status-warn/10 px-4 py-3 text-sm text-status-warn"
      role="status"
      aria-label="Mock data notice"
    >
      <span className="font-semibold">MOCK DATA:</span> Values shown are layout placeholders only. Runtime
      results will be rendered verbatim from approved engine/API outputs; no client-side scoring.
    </div>
  );
}
