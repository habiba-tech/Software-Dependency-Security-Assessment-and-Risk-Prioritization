export type Role = "developer" | "researcher" | "admin";

export type NavItem = {
  label: string;
  path: string;
  badge?: string;
  roles?: Role[];
};
