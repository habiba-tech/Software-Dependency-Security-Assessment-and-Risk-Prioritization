import { apiRequest } from "./client";
import { ENDPOINTS } from "./endpoints";
import type {
  LoginRequest,
  PasswordResetConfirmRequest,
  PasswordResetRequest,
  RegisterRequest,
  User,
} from "./types";

export function register(body: RegisterRequest): Promise<User | null> {
  return apiRequest<User | null>(ENDPOINTS.register, { method: "POST", body, csrf: false });
}

export function login(body: LoginRequest): Promise<User | null> {
  return apiRequest<User | null>(ENDPOINTS.login, { method: "POST", body, csrf: false });
}

export function logout(): Promise<null> {
  return apiRequest<null>(ENDPOINTS.logout, { method: "POST" });
}

export function getCurrentUser(): Promise<User> {
  return apiRequest<User>(ENDPOINTS.me, { method: "GET" });
}

export function requestPasswordReset(body: PasswordResetRequest): Promise<unknown> {
  return apiRequest<unknown>(ENDPOINTS.passwordReset, { method: "POST", body, csrf: false });
}

export function confirmPasswordReset(body: PasswordResetConfirmRequest): Promise<unknown> {
  return apiRequest<unknown>(ENDPOINTS.passwordResetConfirm, { method: "POST", body, csrf: false });
}
