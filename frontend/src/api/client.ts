import { API_BASE_PATH } from "./endpoints";
import { ApiError, networkError, toApiError } from "./errors";
import { CSRF_HEADER, getCsrfToken, isMutatingMethod } from "./csrf";
import { API_BASE_URL, PREVIEW_MODE } from "./config";

type RequestOptions = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  csrf?: boolean;
};

function resolveUrl(path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE_URL}${API_BASE_PATH}${normalizedPath}`;
}

async function parsePayload(response: Response): Promise<unknown> {
  if (response.status === 204) return null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      return await response.json();
    } catch {
      return null;
    }
  }
  return null;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  if (PREVIEW_MODE) {
    throw new ApiError({
      status: 0,
      code: "PREVIEW_MODE",
      message: "Live API is disabled in preview mode. Start the backend or unset VITE_PREVIEW_MODE for real requests.",
      isNetworkError: false,
    });
  }

  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(options.headers ?? {}),
  };

  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    if (options.body instanceof FormData) {
      body = options.body;
      // Let browser set multipart boundary.
    } else {
      headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
      body = JSON.stringify(options.body);
    }
  }

  const needsCsrf = options.csrf ?? isMutatingMethod(method);
  if (needsCsrf) {
    const token = getCsrfToken();
    if (token) {
      headers[CSRF_HEADER] = token;
    }
  }

  let response: Response;
  try {
    response = await fetch(resolveUrl(path), {
      method,
      headers,
      body,
      credentials: "include",
      cache: "no-store",
      signal: options.signal,
    });
  } catch {
    throw networkError();
  }

  const payload = await parsePayload(response);
  if (!response.ok) {
    throw toApiError(response.status, payload);
  }
  return payload as T;
}

export type { ApiError };
