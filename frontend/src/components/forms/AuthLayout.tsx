import type { PropsWithChildren, ReactNode } from "react";

type Props = PropsWithChildren<{ title: string; subtitle: string; footer?: ReactNode }>;

export function AuthLayout({ title, subtitle, footer, children }: Props) {
  return (
    <div className="min-h-screen bg-bg px-4 py-10 text-text-primary">
      <div className="mx-auto w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="inline-flex items-center gap-2">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-accent-cyan shadow-[0_0_10px_rgba(34,211,238,0.9)]" />
            <span className="text-sm font-semibold tracking-[0.18em]">DEP RISK</span>
          </div>
          <p className="mt-2 text-[11px] uppercase tracking-[0.2em] text-text-muted">Track B Dashboard</p>
        </div>
        <div className="rounded-lg border border-border bg-surface p-6 shadow-panel">
          <h1 className="text-xl font-semibold text-text-primary">{title}</h1>
          <p className="mt-2 text-sm text-text-secondary">{subtitle}</p>
          <div className="mt-6">{children}</div>
        </div>
        {footer ? <div className="mt-4 text-center text-sm text-text-secondary">{footer}</div> : null}
      </div>
    </div>
  );
}
