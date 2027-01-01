export function LoadingBlock({ label = "Loading..." }: { label?: string }) {
  return (
    <div className="space-y-3" role="status" aria-live="polite" aria-label={label}>
      <div className="h-4 w-40 animate-pulse rounded bg-elevated" />
      <div className="h-4 w-full max-w-md animate-pulse rounded bg-elevated" />
      <div className="h-4 w-full max-w-sm animate-pulse rounded bg-elevated" />
      <span className="sr-only">{label}</span>
    </div>
  );
}
