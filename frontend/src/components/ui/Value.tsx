type Props = { value: unknown; label?: string };

function displayValue(value: unknown): string {
  if (value === null) return "— (null / not available)";
  if (value === undefined) return "— (unavailable)";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "— (invalid number)";
  if (typeof value === "string") return value === "" ? "— (empty)" : value;
  if (typeof value === "boolean") return value ? "true" : "false";
  return JSON.stringify(value);
}

export function Value({ value }: Props) {
  const text = displayValue(value);
  const muted = text.startsWith("—");
  return <span className={muted ? "text-text-muted" : "text-text-primary"}>{text}</span>;
}
