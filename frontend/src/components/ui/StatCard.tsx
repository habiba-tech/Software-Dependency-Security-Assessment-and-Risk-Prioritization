type StatCardProps = {
  label: string;
  value: string;
  detail: string;
  tone?: "default" | "danger" | "success";
};

const toneClasses = {
  default: "text-text-primary",
  danger: "text-status-danger",
  success: "text-status-success",
};

export function StatCard({ label, value, detail, tone = "default" }: StatCardProps) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-4 shadow-panel">
      <p className="text-xs font-medium uppercase tracking-wide text-text-muted">{label}</p>
      <p className={`mt-2 text-2xl font-semibold ${toneClasses[tone]}`}>{value}</p>
      <p className="mt-2 text-xs text-text-secondary">{detail}</p>
    </div>
  );
}
