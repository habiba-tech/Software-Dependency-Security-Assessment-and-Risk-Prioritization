import { useAuth } from "../../auth/useAuth";

type HeaderProps = {
  title: string;
  subtitle?: string;
  onMenuClick: () => void;
  menuOpen: boolean;
};

export function Header({ title, subtitle, onMenuClick, menuOpen }: HeaderProps) {
  const { user } = useAuth();
  const initial = (user?.display_name || user?.email || "U").charAt(0).toUpperCase();
  return (
    <header className="sticky top-0 z-20 border-b border-border bg-bg/95 backdrop-blur">
      <div className="flex min-h-16 items-center justify-between gap-4 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="rounded-md border border-border bg-surface px-3 py-2 text-sm text-text-secondary hover:text-text-primary lg:hidden"
            onClick={onMenuClick}
            aria-label="Open navigation"
            aria-controls="primary-navigation"
            aria-expanded={menuOpen}
          >
            Menu
          </button>
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-lg font-semibold text-text-primary sm:text-xl">{title}</h1>
              <span className="hidden rounded border border-accent-cyan/30 bg-accent-cyan/10 px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide text-accent-cyan sm:inline-flex">
                Phase 6
              </span>
            </div>
            {subtitle ? <p className="mt-0.5 text-sm text-text-secondary">{subtitle}</p> : null}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="hidden text-right md:block">
            <p className="text-xs text-text-muted">Workspace</p>
            <p className="text-sm text-text-secondary">Dependency Security Assessment</p>
          </div>
          <div className="flex h-9 w-9 items-center justify-center rounded-full border border-border bg-surface text-sm font-semibold text-accent-cyan" aria-label="User avatar">
            {initial}
          </div>
        </div>
      </div>
    </header>
  );
}
