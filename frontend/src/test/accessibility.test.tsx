import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AuthContext, type AuthContextValue } from "../auth/auth-context";
import { RoleRoute } from "../auth/RouteGuards";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { LoadingBlock } from "../components/ui/LoadingBlock";

const baseAuth: AuthContextValue = {
  status: "anonymous",
  user: null,
  error: null,
  apiUnavailable: false,
  previewMode: false,
  refresh: vi.fn(async () => {}),
  login: vi.fn(async () => {}),
  register: vi.fn(async () => {}),
  logout: vi.fn(async () => {}),
  requestPasswordReset: vi.fn(async () => {}),
  confirmPasswordReset: vi.fn(async () => {}),
  hasRole: () => false,
  clearError: vi.fn(),
};

function withAuth(value: Partial<AuthContextValue>, children: React.ReactNode) {
  return <AuthContext.Provider value={{ ...baseAuth, ...value }}>{children}</AuthContext.Provider>;
}

describe("accessibility and guards", () => {
  it("announces loading skeletons", () => {
    render(<LoadingBlock label="Loading accounts..." />);
    expect(screen.getByRole("status", { name: "Loading accounts..." })).toBeInTheDocument();
    expect(screen.getByText("Loading accounts...")).toBeInTheDocument();
  });

  it("announces API-unavailable state", () => {
    render(withAuth({ apiUnavailable: true }, <ApiStatusBanner />));
    expect(screen.getByText(/API unavailable:/i)).toBeInTheDocument();
  });

  it("redirects researcher away from developer-only routes", () => {
    render(
      withAuth(
        { status: "authenticated", user: { id: "u1", email: "r@example.com", role: "researcher" }, hasRole: (...roles) => roles.includes("researcher") },
        <MemoryRouter initialEntries={["/projects/p1/upload"]}>
          <Routes>
            <Route element={<RoleRoute allow={["developer"]} />}>
              <Route path="/projects/:projectId/upload" element={<div>Owner upload</div>} />
            </Route>
            <Route path="/access-denied" element={<div>Not authorized</div>} />
          </Routes>
        </MemoryRouter>,
      ),
    );
    expect(screen.getByText("Not authorized")).toBeInTheDocument();
    expect(screen.queryByText("Owner upload")).not.toBeInTheDocument();
  });
});
