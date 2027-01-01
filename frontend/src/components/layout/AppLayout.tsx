import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { navItems } from "../../app/navigation";
import { ApiStatusBanner } from "../ui/ApiStatusBanner";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

const subtitles: Record<string, string> = {
  "/": "Operational view of assessment status, risk posture, and recent activity.",
  "/projects": "Project inventory and ownership boundaries.",
  "/upload": "Upload package manifests for validation and assessment.",
  "/findings": "Finding-level evidence and scoring details.",
  "/rankings": "Approach A/B/C risk ranking views.",
  "/sensitivity": "SA1-SA10 sensitivity analysis views.",
  "/history": "Assessment history and run comparison.",
  "/research": "Curated research preparation and result summaries.",
  "/reports": "Assessment report artifacts and exports.",
  "/settings": "Profile, sessions, and account settings.",
};

export function AppLayout() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const location = useLocation();
  const active = navItems.find((item) =>
    item.path === "/" ? location.pathname === "/" : location.pathname.startsWith(item.path),
  );
  const title = active?.label ?? "Dashboard";
  const subtitle = subtitles[active?.path ?? "/"] ?? subtitles["/"];

  return (
    <div className="min-h-screen bg-bg text-text-primary lg:flex">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-accent-cyan focus:px-3 focus:py-2 focus:text-bg"
      >
        Skip to content
      </a>
      <Sidebar open={mobileNavOpen} onClose={() => setMobileNavOpen(false)} />
      <div className="min-w-0 flex-1">
        <Header title={title} subtitle={subtitle} onMenuClick={() => setMobileNavOpen(true)} menuOpen={mobileNavOpen} />
        <main id="main-content" className="px-4 py-6 sm:px-6">
          <ApiStatusBanner />
          <Outlet />
        </main>
      </div>
    </div>
  );
}
