import type { NavItem, Role } from "../types/ui";

export const navItems: NavItem[] = [
  { label: "Overview", path: "/", roles: ["developer", "researcher", "admin"] },
  { label: "Projects", path: "/projects", roles: ["developer", "researcher", "admin"] },
  { label: "Upload & Analyze", path: "/upload", roles: ["developer"] },
  { label: "Findings", path: "/findings", roles: ["developer", "researcher", "admin"] },
  { label: "Risk Rankings (A/B/C)", path: "/rankings", roles: ["developer", "researcher", "admin"] },
  { label: "Sensitivity (SA1-SA10)", path: "/sensitivity", roles: ["developer", "researcher", "admin"] },
  { label: "History & Compare", path: "/history", roles: ["developer", "researcher", "admin"] },
  { label: "Research (read-only)", path: "/research", badge: "read-only", roles: ["developer", "researcher", "admin"] },
  { label: "Reports", path: "/reports", roles: ["developer", "researcher", "admin"] },
  { label: "Settings", path: "/settings", roles: ["developer"] },
];

export function navItemsForRole(role: Role | null): NavItem[] {
  if (!role) return navItems;
  return navItems.filter((item) => !item.roles || item.roles.includes(role));
}
