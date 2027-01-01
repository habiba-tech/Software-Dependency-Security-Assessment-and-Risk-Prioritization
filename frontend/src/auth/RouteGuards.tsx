import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "./useAuth";
import type { Role } from "../api/types";

export function ProtectedRoute() {
  const { status } = useAuth();
  const location = useLocation();
  if (status === "loading") {
    return <div className="p-6 text-sm text-text-secondary">Checking session...</div>;
  }
  if (status !== "authenticated") {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <Outlet />;
}

export function RoleRoute({ allow }: { allow: Role[] }) {
  const { status, user } = useAuth();
  if (status === "loading") {
    return <div className="p-6 text-sm text-text-secondary">Checking session...</div>;
  }
  if (!user) return <Navigate to="/login" replace />;
  if (!allow.includes(user.role)) return <Navigate to="/access-denied" replace />;
  return <Outlet />;
}

export function PublicOnlyRoute() {
  const { status } = useAuth();
  if (status === "loading") {
    return <div className="p-6 text-sm text-text-secondary">Checking session...</div>;
  }
  if (status === "authenticated") return <Navigate to="/" replace />;
  return <Outlet />;
}
