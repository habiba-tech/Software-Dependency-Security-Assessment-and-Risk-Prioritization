export const API_BASE_URL = ((import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "").replace(/\/$/, "");

// Preview mode is explicit opt-in for UI review without a running backend.
// It disables live API bootstrap/auth calls on startup; real auth remains in normal mode.
export const PREVIEW_MODE = (import.meta.env.VITE_PREVIEW_MODE as string | undefined) === "true";
