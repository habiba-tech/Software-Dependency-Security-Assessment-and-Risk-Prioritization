import { useCallback, useEffect, useMemo, useState } from "react";
import type { PropsWithChildren } from "react";
import { ApiError } from "../api/errors";
import { clearCsrfToken } from "../api/csrf";
import * as authApi from "../api/auth";
import { PREVIEW_MODE } from "../api/config";
import type { LoginRequest, PasswordResetConfirmRequest, PasswordResetRequest, RegisterRequest, Role, User } from "../api/types";
import { AuthContext, type AuthContextValue, type AuthStatus } from "./auth-context";

export function AuthProvider({ children }: PropsWithChildren) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<User | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [apiUnavailable, setApiUnavailable] = useState(false);

  const refresh = useCallback(async () => {
    if (PREVIEW_MODE) {
      // Explicit UI-review mode: do not attempt live /auth/me or fake authentication.
      setUser(null);
      setStatus("anonymous");
      clearCsrfToken();
      setApiUnavailable(false);
      setError(null);
      return;
    }
    try {
      const me = await authApi.getCurrentUser();
      setUser(me);
      setStatus("authenticated");
      setApiUnavailable(false);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setStatus("anonymous");
        clearCsrfToken();
        setApiUnavailable(false);
        return;
      }
      // Backend unavailable/unconfigured: remain unauthenticated; show explicit unavailable state.
      setUser(null);
      setStatus("anonymous");
      clearCsrfToken();
      setApiUnavailable(err instanceof ApiError ? err.isNetworkError || err.status === 0 : true);
      setError(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const login = useCallback(async (body: LoginRequest) => {
    if (PREVIEW_MODE) throw new ApiError({ status: 0, code: "PREVIEW_MODE", message: "Live authentication is disabled in preview mode." });
    setError(null);
    await authApi.login(body);
    await refresh();
  }, [refresh]);

  const register = useCallback(async (body: RegisterRequest) => {
    if (PREVIEW_MODE) throw new ApiError({ status: 0, code: "PREVIEW_MODE", message: "Live registration is disabled in preview mode." });
    setError(null);
    await authApi.register(body);
  }, []);

  const logout = useCallback(async () => {
    setError(null);
    try {
      if (!PREVIEW_MODE) await authApi.logout();
    } finally {
      clearCsrfToken();
      setUser(null);
      setStatus("anonymous");
    }
  }, []);

  const requestPasswordReset = useCallback(async (body: PasswordResetRequest) => {
    if (PREVIEW_MODE) throw new ApiError({ status: 0, code: "PREVIEW_MODE", message: "Live password reset is disabled in preview mode." });
    setError(null);
    await authApi.requestPasswordReset(body);
  }, []);

  const confirmPasswordReset = useCallback(async (body: PasswordResetConfirmRequest) => {
    if (PREVIEW_MODE) throw new ApiError({ status: 0, code: "PREVIEW_MODE", message: "Live password reset is disabled in preview mode." });
    setError(null);
    await authApi.confirmPasswordReset(body);
  }, []);

  const hasRole = useCallback((...roles: Role[]) => !!user && roles.includes(user.role), [user]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      error,
      apiUnavailable,
      previewMode: PREVIEW_MODE,
      refresh,
      login,
      register,
      logout,
      requestPasswordReset,
      confirmPasswordReset,
      hasRole,
      clearError: () => setError(null),
    }),
    [status, user, error, apiUnavailable, refresh, login, register, logout, requestPasswordReset, confirmPasswordReset, hasRole],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
