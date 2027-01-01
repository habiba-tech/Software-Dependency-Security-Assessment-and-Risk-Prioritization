type StatusBadgeProps = {
  label: string;
  tone?: "neutral" | "info" | "warn" | "danger" | "success";
};

const tones = {
  neutral: "border-border bg-elevated text-text-secondary",
  info: "border-accent-blue/30 bg-accent-blue/10 text-accent-blue",
  warn: "border-status-warn/30 bg-status-warn/10 text-status-warn",
  danger: "border-status-danger/30 bg-status-danger/10 text-status-danger",
  success: "border-status-success/30 bg-status-success/10 text-status-success",
};

export function StatusBadge({ label, tone = "neutral" }: StatusBadgeProps) {
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[11px] font-medium ${tones[tone]}`}>
      {label}
    </span>
  );
}
