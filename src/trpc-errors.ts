import { TRPCError, type TRPC_ERROR_CODE_KEY } from "@trpc/server";
import { PaymosApiError, PaymosConfigurationError, PaymosError } from "./errors.js";

interface SafeTRPCMapping {
  readonly code: TRPC_ERROR_CODE_KEY;
  readonly message: string;
}

const HTTP_STATUS_TO_TRPC: Readonly<Record<number, SafeTRPCMapping>> = {
  400: {
    code: "BAD_REQUEST",
    message: "Paymos rejected the request parameters.",
  },
  401: {
    code: "UNAUTHORIZED",
    message: "Paymos API authentication failed.",
  },
  403: {
    code: "FORBIDDEN",
    message: "Paymos API denied access to this resource.",
  },
  404: {
    code: "NOT_FOUND",
    message: "Paymos resource was not found.",
  },
  409: {
    code: "CONFLICT",
    message: "Paymos resource conflict.",
  },
  410: {
    code: "NOT_FOUND",
    message: "Paymos resource is no longer available.",
  },
  429: {
    code: "TOO_MANY_REQUESTS",
    message: "Paymos API rate limit exceeded. Retry later.",
  },
  503: {
    code: "SERVICE_UNAVAILABLE",
    message: "Paymos API is temporarily unavailable.",
  },
};

/**
 * Safely maps any Paymos error into a tRPC v11 `TRPCError` with exact status-to-code mapping
 * and static client-safe messages.
 *
 * Security guarantee: NEVER forwards raw upstream HTTP bodies, upstream `detail`/`message`,
 * stack traces, or credentials to tRPC clients (and never attaches raw `cause` to the `TRPCError`).
 */
export function mapPaymosErrorToTRPCError(error: unknown): TRPCError {
  if (error instanceof TRPCError) {
    return error;
  }

  if (error instanceof PaymosApiError) {
    const exact = HTTP_STATUS_TO_TRPC[error.status];
    if (exact) {
      return new TRPCError({ code: exact.code, message: exact.message });
    }
    if (error.status >= 500 && error.status <= 599) {
      return new TRPCError({
        code: "INTERNAL_SERVER_ERROR",
        message: "Paymos API encountered an upstream error.",
      });
    }
    if (error.status >= 400 && error.status <= 499) {
      return new TRPCError({
        code: "BAD_REQUEST",
        message: "Paymos API rejected the request.",
      });
    }
    return new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Paymos API returned an unexpected status.",
    });
  }

  if (error instanceof PaymosConfigurationError) {
    return new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Paymos integration configuration error.",
    });
  }

  if (error instanceof PaymosError) {
    const causeName = error.cause instanceof Error ? error.cause.name : "";
    if (causeName === "TimeoutError" || causeName === "AbortError") {
      return new TRPCError({
        code: "TIMEOUT",
        message: "Paymos API request timed out.",
      });
    }
    return new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Paymos API request failed.",
    });
  }

  if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
    return new TRPCError({
      code: "TIMEOUT",
      message: "Paymos API request timed out.",
    });
  }

  return new TRPCError({
    code: "INTERNAL_SERVER_ERROR",
    message: "Paymos integration encountered an unexpected error.",
  });
}
