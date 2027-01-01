import type { PropsWithChildren, ReactNode } from "react";

type PanelProps = PropsWithChildren<{
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  className?: string;
}>;

export function Panel({ title, subtitle, action, className = "", children }: PanelProps) {
  return (
    <section className={`rounded-lg border border-border bg-surface shadow-panel ${className}`}>
      {(title || action) && (
        <div className="flex items-start justify-between gap-4 border-b border-border px-4 py-3 sm:px-5">
          <div>
            {title ? <h2 className="text-sm font-semibold text-text-primary">{title}</h2> : null}
            {subtitle ? <p className="mt-1 text-xs text-text-secondary">{subtitle}</p> : null}
          </div>
          {action ? <div className="shrink-0">{action}</div> : null}
        </div>
      )}
      <div className="px-4 py-4 sm:px-5">{children}</div>
    </section>
  );
}
