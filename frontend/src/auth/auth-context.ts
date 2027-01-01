import { createContext } from "react";
import type { LoginRequest, PasswordResetConfirmRequest, PasswordResetRequest, RegisterRequest, Role, User } from "../api/types";

export type AuthStatus = "loading" | "authenticated" | "anonymous";

export type AuthContextValue = {
  status: AuthStatus;
  user: User | null;
  error: string | null;
  apiUnavailable: boolean;
  previewMode: boolean;
  refresh: () => Promise<void>;
  login: (body: LoginRequest) => Promise<void>;
  register: (body: RegisterRequest) => Promise<void>;
  logout: () => Promise<void>;
  requestPasswordReset: (body: PasswordResetRequest) => Promise<void>;
  confirmPasswordReset: (body: PasswordResetConfirmRequest) => Promise<void>;
  hasRole: (...roles: Role[]) => boolean;
  clearError: () => void;
};

export const AuthContext = createContext<AuthContextValue | undefined>(undefined);
