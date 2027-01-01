import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { useAuth } from "../auth/useAuth";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { Value } from "../components/ui/Value";
import { navItemsForRole } from "../app/navigation";
import { toApiError } from "../api/errors";

vi.mock("../api/config", () => ({ PREVIEW_MODE: true, API_BASE_URL: "" }));
vi.mock("../api/auth", () => ({ getCurrentUser: vi.fn() }));

import * as authApi from "../api/auth";

function Probe() {
  const { status, previewMode, apiUnavailable } = useAuth();
  return <div data-testid="probe">{status}|{String(previewMode)}|{String(apiUnavailable)}</div>;
}

describe("Step 4 frontend checks", () => {
  beforeEach(() => vi.clearAllMocks());

  it("preview mode skips /auth/me bootstrap and does not call live auth", async () => {
    render(<MemoryRouter><AuthProvider><Probe /><ApiStatusBanner /></AuthProvider></MemoryRouter>);
    expect(await screen.findByTestId("probe")).toHaveTextContent("anonymous|true|false");
    expect(authApi.getCurrentUser).not.toHaveBeenCalled();
    expect(screen.getByText(/Preview mode:/i)).toBeInTheDocument();
  });

  it("renders null, unavailable and zero distinctly", () => {
    const { container } = render(<div>
      <span data-testid="null"><Value value={null} /></span>
      <span data-testid="undef"><Value value={undefined} /></span>
      <span data-testid="zero"><Value value={0} /></span>
    </div>);
    expect(screen.getByTestId("null")).toHaveTextContent("— (null / not available)");
    expect(screen.getByTestId("undef")).toHaveTextContent("— (unavailable)");
    expect(screen.getByTestId("zero")).toHaveTextContent("0");
    expect(container).toBeTruthy();
  });

  it("maps API errors to safe generic messages for 401/429", () => {
    expect(toApiError(401, { message: "leak" }).message).toBe("Authentication is required.");
    expect(toApiError(429, { message: "leak" }).message).toBe("Too many requests. Please try again later.");
  });

  it("restricts researcher navigation (owner-only items hidden)", () => {
    const labels = navItemsForRole("researcher").map((i) => i.label);
    expect(labels).not.toContain("Upload & Analyze");
    expect(labels).not.toContain("Settings");
    expect(labels).toContain("Overview");
  });
});
