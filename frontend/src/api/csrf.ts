/*
 * CSRF transport note (approved D-P5-05 / Phase 5 REST contract):
 * - Server-side session cookie is HttpOnly/Secure/SameSite=Strict (D-P5-01 Option B).
 * - All cookie-authenticated state-changing requests require a session-bound synchronizer CSRF token.
 * - X-CSRF-Token header transport is PROPOSED in docs (exact transport subject to technical spec).
 * This client uses X-CSRF-Token only as a configurable/proposed transport; it does not invent
 * token bootstrap endpoints. The token must be supplied by an approved backend mechanism later.
 */
export const CSRF_HEADER = "X-CSRF-Token";

let csrfToken: string | null = null;

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function setCsrfToken(token: string | null): void {
  csrfToken = token && token.trim() ? token.trim() : null;
}

export function clearCsrfToken(): void {
  csrfToken = null;
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export function isMutatingMethod(method: string | undefined): boolean {
  return MUTATING_METHODS.has((method ?? "GET").toUpperCase());
}
