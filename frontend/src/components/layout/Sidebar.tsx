import { useEffect } from "react";
import { NavLink } from "react-router-dom";
import { navItemsForRole } from "../../app/navigation";
import { useAuth } from "../../auth/useAuth";

type SidebarProps = {
  open: boolean;
  onClose: () => void;
};

export function Sidebar({ open, onClose }: SidebarProps) {
  const { user, logout, previewMode } = useAuth();
  const items = navItemsForRole(user?.role ?? (previewMode ? "developer" : null));

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <>
      <div
        className={`fixed inset-0 z-30 bg-black/50 lg:hidden ${open ? "block" : "hidden"}`}
        aria-hidden="true"
        onClick={onClose}
      />
      <aside
        id="primary-navigation"
        className={`fixed inset-y-0 left-0 z-40 flex w-[260px] flex-col border-r border-border bg-surface transition-transform lg:static lg:translate-x-0 ${
          open ? "visible translate-x-0" : "invisible -translate-x-full lg:visible lg:translate-x-0"
        }`}
        aria-label="Primary navigation"
      >
        <div className="flex h-16 items-center justify-between border-b border-border px-5">
          <div>
            <div className="flex items-center gap-2">
              <span className="inline-block h-2.5 w-2.5 rounded-full bg-accent-cyan shadow-[0_0_10px_rgba(34,211,238,0.9)]" aria-hidden="true" />
              <span className="text-sm font-semibold tracking-[0.18em] text-text-primary">DEP RISK</span>
            </div>
            <p className="mt-1 text-[11px] uppercase tracking-[0.2em] text-text-muted">Track B Dashboard</p>
          </div>
          <button
            type="button"
            className="rounded px-2 py-1 text-sm text-text-secondary hover:bg-elevated lg:hidden"
            onClick={onClose}
            aria-label="Close navigation menu"
          >
            Close
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Dashboard sections">
          <ul className="space-y-1">
            {items.map((item) => (
              <li key={item.path}>
                <NavLink
                  to={item.path}
                  end={item.path === "/"}
                  onClick={onClose}
                  className={({ isActive }) =>
                    `flex items-center justify-between rounded-md px-3 py-2 text-sm transition-colors ${
                      isActive
                        ? "bg-elevated text-accent-cyan ring-1 ring-accent-cyan/30"
                        : "text-text-secondary hover:bg-elevated hover:text-text-primary"
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span>{item.label}</span>
                      <span className="flex items-center gap-2">
                        {item.badge ? (
                          <span className="rounded border border-border px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-text-muted">
                            {item.badge}
                          </span>
                        ) : null}
                        {isActive ? <span className="sr-only">(current page)</span> : null}
                      </span>
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        <div className="border-t border-border px-4 py-4">
          <div className="rounded-md bg-elevated px-3 py-3">
            <p className="text-xs text-text-muted">Signed in as</p>
            <p className="mt-1 truncate text-sm font-medium text-text-primary">{user?.email ?? (previewMode ? "preview@local (no auth)" : "Unknown user")}</p>
            <div className="mt-2 flex items-center justify-between gap-2">
              <span className="rounded bg-accent-blue/15 px-2 py-0.5 text-[11px] font-medium text-accent-blue" aria-label={`Role: ${user?.role ?? (previewMode ? "preview" : "unknown")}`}>
                {user?.role ?? (previewMode ? "preview (no role)" : "unknown")}
              </span>
              <button
                type="button"
                className="text-xs text-text-secondary underline-offset-2 hover:text-text-primary hover:underline"
                onClick={() => void logout()}
                aria-label="Sign out"
              >
                Logout
              </button>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
