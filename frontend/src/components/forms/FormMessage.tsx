type Props = { tone: "error" | "success" | "info"; message: string };

const tones = {
  error: "border-status-danger/30 bg-status-danger/10 text-status-danger",
  success: "border-status-success/30 bg-status-success/10 text-status-success",
  info: "border-accent-blue/30 bg-accent-blue/10 text-accent-blue",
};

export function FormMessage({ tone, message }: Props) {
  return (
    <div className={`rounded-md border px-3 py-2 text-sm ${tones[tone]}`} role={tone === "error" ? "alert" : "status"}>
      {message}
    </div>
  );
}
