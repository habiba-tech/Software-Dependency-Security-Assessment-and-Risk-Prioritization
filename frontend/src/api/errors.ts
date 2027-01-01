import type { ApiErrorEnvelope } from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;
  readonly requestId?: string;
  readonly isNetworkError: boolean;

  constructor(args: {
    status: number;
    code: string;
    message: string;
    details?: Record<string, unknown>;
    requestId?: string;
    isNetworkError?: boolean;
  }) {
    super(args.message);
    this.name = "ApiError";
    this.status = args.status;
    this.code = args.code;
    this.details = args.details;
    this.requestId = args.requestId;
    this.isNetworkError = args.isNetworkError ?? false;
  }
}

const GENERIC_MESSAGES: Record<number, string> = {
  400: "The request could not be processed. Check the form and try again.",
  401: "Authentication is required.",
  403: "You do not have permission to perform this action.",
  404: "The requested resource was not found.",
  409: "The request could not be completed because of a conflict.",
  413: "The upload is too large.",
  422: "The submitted data could not be validated.",
  429: "Too many requests. Please try again later.",
  500: "An unexpected error occurred. Please try again.",
  502: "The service is temporarily unavailable. Please try again.",
  503: "The service is temporarily unavailable. Please try again.",
};

function sanitizeMessage(status: number, message: unknown): string {
  if (status === 401 || status === 429) {
    return GENERIC_MESSAGES[status];
  }
  if (typeof message === "string") {
    const trimmed = message.trim();
    if (trimmed.length > 0 && trimmed.length <= 200 && !/[<>]/.test(trimmed)) {
      return trimmed;
    }
  }
  return GENERIC_MESSAGES[status] ?? "The request could not be completed.";
}

export function toApiError(status: number, payload: unknown): ApiError {
  const env = (payload && typeof payload === "object" ? payload : {}) as Partial<ApiErrorEnvelope>;
  return new ApiError({
    status,
    code: typeof env.code === "string" && env.code ? env.code : `HTTP_${status}`,
    message: sanitizeMessage(status, env.message),
    details: env.details && typeof env.details === "object" ? env.details : undefined,
    requestId: typeof env.request_id === "string" ? env.request_id : undefined,
  });
}

export function networkError(): ApiError {
  return new ApiError({
    status: 0,
    code: "NETWORK_ERROR",
    message: "Unable to reach the server. Check your connection and try again.",
    isNetworkError: true,
  });
}
