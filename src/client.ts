import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  PAYMOS_API_BASE_URL,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isPaymosDepositOnlyNetwork,
} from "./constants.js";
import {
  buildCanonicalQuery,
  encodePathSegment,
  normalizeRawQueryString,
  signRequestHeaders,
} from "./crypto.js";
import {
  DEFAULT_MAX_RETRY_DELAY_MS,
  MAX_TIMER_DELAY_MS,
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  parseRetryAfterMs,
  redactSecrets,
} from "./errors.js";
import type {
  Balance,
  ConfirmInvoicePaymentParams,
  CreateInvoiceParams,
  CreatePaymentChannelParams,
  CreateRefundParams,
  CreateWithdrawalParams,
  Invoice,
  InvoiceListPage,
  InvoiceProduct,
  ListInvoicesParams,
  ListPaymentChannelsParams,
  ListRefundsParams,
  ListWithdrawalsParams,
  PaymentChannel,
  PaymentChannelDeposit,
  PaymentChannelDepositFeedPage,
  PaymentChannelListPage,
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
  ReadPaymentChannelDepositsParams,
  Refund,
  RefundListPage,
  ServerTimeResponse,
  SimulatePaymentChannelDepositParams,
  Withdrawal,
  WithdrawalListPage,
} from "./types.js";
import { countUnicodeScalars } from "./utf8.js";

export interface PaymosRetryOptions {
  /** Maximum retries for safe idempotent methods (`GET`, `HEAD`, `OPTIONS`). Defaults to `2`. */
  readonly maxRetries?: number | undefined;
  /** Initial exponential backoff delay in milliseconds. Defaults to `150`. */
  readonly baseDelayMs?: number | undefined;
  /** Maximum capped retry delay in milliseconds (including `Retry-After`). Defaults to `30000`. */
  readonly maxRetryDelayMs?: number | undefined;
}

export interface PaymosClientTransportOptions {
  /**
   * Paymos Merchant API root URL. Defaults to `"https://api.paymos.io"` for both Sandbox and Production.
   * Public HTTPS root URLs are accepted; plain HTTP is accepted ONLY for exact loopback hosts
   * (`localhost`, `127.0.0.1`, `[::1]`) when using test keys (`pk_test_*` / `rk_test_*`).
   * Live keys (`pk_live_*` / `rk_live_*`) ALWAYS require HTTPS.
   */
  readonly baseUrl?: string | undefined;
  /** Total per-attempt request timeout in milliseconds (headers + body). Defaults to `20000`. */
  readonly timeoutMs?: number | undefined;
  /** Maximum response body size in bytes before aborting the stream. Defaults to `10485760` (10 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Safe-method retry configuration, or `false` to disable retries. */
  readonly retry?: PaymosRetryOptions | false | undefined;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: typeof globalThis.fetch | undefined;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  readonly clock?: (() => number) | undefined;
  /** Custom sleep implementation for retry delays (useful in tests). */
  readonly sleep?: ((ms: number, signal?: AbortSignal) => Promise<void>) | undefined;
}

export interface PaymosClientOptions extends PaymosClientTransportOptions {
  /** Paymos Payment API key (`pk_test_*` or `pk_live_*`). */
  readonly apiKey?: string | undefined;
  /** Paymos Payment API secret (`sk_test_*` or `sk_live_*`) paired with `apiKey`. */
  readonly apiSecret?: string | undefined;
  /** Dedicated Paymos Payout API key (`rk_test_*` or `rk_live_*`). */
  readonly payoutApiKey?: string | undefined;
  /** Paymos Payout API secret (`sk_test_*` or `sk_live_*`) paired with `payoutApiKey`. */
  readonly payoutApiSecret?: string | undefined;
}

export interface RequestCallOptions {
  readonly signal?: AbortSignal | undefined;
}

export interface RawRequestOptions extends RequestCallOptions {
  readonly body?: unknown;
  readonly query?: string | undefined;
  readonly authenticated?: boolean | undefined;
  readonly credentialKind?: "payment" | "payout" | "any" | undefined;
}

const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_CRYPTO_ASSETS);
const SIMULATE_INVOICE_STAGE_SET = new Set<string>(PAYMOS_SIMULATE_INVOICE_STAGES);
const SIMULATE_REFUND_STATUS_SET = new Set<string>(PAYMOS_SIMULATE_REFUND_STATUSES);
const SIMULATE_DEPOSIT_STAGE_SET = new Set<string>(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const PAYMENT_API_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PAYOUT_API_KEY_RE = /^rk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PRINTABLE_ASCII_SECRET_RE = /^[\x20-\x7e]+$/;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec)_/i;
const SK_PREFIX_RE = /^sk_/i;
const VALID_SK_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/i;
const PRINTABLE_ASCII_PATH_RE = /^\/[\x21-\x7e]*$/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const NON_NEGATIVE_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const FORBIDDEN_REFUND_FIELDS = [
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const;
const CUSTOM_INSPECT_SYMBOL = Symbol.for("nodejs.util.inspect.custom");
const responseTextDecoder = new TextDecoder("utf-8");

class ResponseSizeLimitError extends PaymosError {}

export function isAcceptedCryptoAsset(currency: string): boolean {
  return ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase());
}

export function isValidNonNegativeDecimalAmount(value: string): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!NON_NEGATIVE_DECIMAL_RE.test(trimmed)) return false;
  return Number.isFinite(Number(trimmed));
}

export function isValidDecimalAmount(value: string): boolean {
  if (!isValidNonNegativeDecimalAmount(value)) return false;
  return /[1-9]/.test(value.trim());
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    octets.push(value);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isReservedOrPrivateIpv4(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6(rawHost: string): number[] | null {
  if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return null;
  let addr = rawHost.slice(1, -1).toLowerCase();
  if (addr === "" || addr.includes("%")) return null;

  let embeddedIpv4Groups: number[] = [];
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4(addr.slice(lastColon + 1));
    if (!ipv4) return null;
    embeddedIpv4Groups = [(ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]];
    addr = addr.slice(0, lastColon);
    if (addr === ":") {
      addr = "::";
    } else if (addr.endsWith(":")) {
      addr += ":";
    }
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseSide = (segment: string): number[] | null => {
    if (segment === "") return [];
    const groups: number[] = [];
    for (const part of segment.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(Number.parseInt(part, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;

  if (halves.length === 1) {
    const combined = [...left, ...embeddedIpv4Groups];
    return combined.length === 8 ? combined : null;
  }

  const right = parseSide(halves[1]!);
  if (!right) return null;
  const totalSpecified = left.length + right.length + embeddedIpv4Groups.length;
  if (totalSpecified >= 8) return null;
  const zeros = new Array<number>(8 - totalSpecified).fill(0);
  return [...left, ...zeros, ...right, ...embeddedIpv4Groups];
}

function isGlobalUnicastIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  if ((g0 & 0xe000) !== 0x2000) return false;
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return false;
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return false;
  if (g0 === 0x2001 && g1 === 0x0db8) return false;
  if (g0 === 0x2002) return false;
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return false;
  return true;
}

function isLoopbackHost(rawHost: string, parsedHost: string): boolean {
  if (rawHost === "localhost" && parsedHost === "localhost") return true;
  if (rawHost === "127.0.0.1" && parsedHost === "127.0.0.1") return true;
  if (rawHost === "[::1]" && (parsedHost === "[::1]" || parsedHost === "::1")) return true;
  return false;
}

/**
 * Strict ASCII-only anti-SSRF validator for Paymos API `baseUrl`.
 *
 * Allows public `https://` root URLs (`https://api.paymos.io` by default) and exact loopback URLs
 * (`localhost`, `127.0.0.1`, `[::1]`) for local integration tests. Rejects non-loopback `http://`,
 * userinfo, query strings, fragments, non-root paths, backslashes, non-ASCII characters,
 * internal hostnames, and private/link-local/metadata/reserved IPv4 and IPv6 addresses.
 */
export function isValidBaseUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  if (NON_PRINTABLE_ASCII_RE.test(rawUrl)) return false;

  const rawMatch = /^(https?):\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i.exec(rawUrl);
  if (!rawMatch) return false;

  const rawHost = rawMatch[2]!.toLowerCase();
  const rawPort = rawMatch[3];

  if (rawHost.includes("%")) return false;
  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (portNum < 1 || portNum > 65535) return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "/") return false;

  const host = parsed.hostname.toLowerCase();
  if (host === "" || NON_PRINTABLE_ASCII_RE.test(host)) return false;

  if (isLoopbackHost(rawHost, host)) {
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  }

  if (parsed.protocol !== "https:") return false;

  if (host.startsWith("[") || host.includes(":")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return false;
    const normalizedHost = host.startsWith("[") ? host : `[${host}]`;
    const groups = parseIpv6(normalizedHost);
    return groups !== null && isGlobalUnicastIpv6(groups);
  }

  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    if (rawHost !== host) return false;
    return !isReservedOrPrivateIpv4(ipv4);
  }

  if (rawHost.endsWith(".") || host.endsWith(".") || host.startsWith(".") || host.includes("..")) {
    return false;
  }

  if (
    host === "localhost" ||
    host === "ip6-localhost" ||
    host === "ip6-loopback" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan") ||
    host.endsWith(".arpa")
  ) {
    return false;
  }

  const labels = host.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }

  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return false;
  }

  return true;
}

export function normalizeBaseUrl(rawUrl: string): string {
  if (!isValidBaseUrl(rawUrl)) {
    throw new PaymosConfigurationError(
      "baseUrl must be a valid public HTTPS root URL (defaults to https://api.paymos.io) or loopback URL (localhost / 127.0.0.1 / [::1]) without userinfo, query, fragment, or path.",
    );
  }
  return new URL(rawUrl).origin;
}

function validatePaymentApiKey(value: unknown): {
  readonly apiKey: string;
  readonly env: "test" | "live";
} {
  if (typeof value !== "string") {
    throw new PaymosConfigurationError(
      "apiKey must be a Paymos Payment key (pk_test_* or pk_live_*) containing printable ASCII characters without whitespace or ':'.",
    );
  }
  const match = PAYMENT_API_KEY_RE.exec(value);
  if (!match) {
    throw new PaymosConfigurationError(
      "apiKey must be a valid Paymos Payment key starting with pk_test_ or pk_live_ (printable ASCII, no whitespace or ':'). Use payoutApiKey for Payout keys (rk_*).",
    );
  }
  return { apiKey: value, env: match[1] as "test" | "live" };
}

function validatePayoutApiKey(value: unknown): {
  readonly apiKey: string;
  readonly env: "test" | "live";
} {
  if (typeof value !== "string") {
    throw new PaymosConfigurationError(
      "payoutApiKey must be a Paymos Payout key (rk_test_* or rk_live_*) containing printable ASCII characters without whitespace or ':'.",
    );
  }
  const match = PAYOUT_API_KEY_RE.exec(value);
  if (!match) {
    throw new PaymosConfigurationError(
      "payoutApiKey must be a valid Paymos Payout key starting with rk_test_ or rk_live_ (printable ASCII, no whitespace or ':').",
    );
  }
  return { apiKey: value, env: match[1] as "test" | "live" };
}

function validateApiSecret(
  value: unknown,
  fieldName: string,
  expectedEnv: "test" | "live",
): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value !== value.trim() ||
    !PRINTABLE_ASCII_SECRET_RE.test(value)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty printable ASCII string without leading or trailing whitespace.`,
    );
  }
  if (FORBIDDEN_SECRET_PREFIX_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a Paymos API secret (sk_test_* or sk_live_*), not an API key or webhook secret.`,
    );
  }
  if (SK_PREFIX_RE.test(value)) {
    const skMatch = VALID_SK_SECRET_RE.exec(value);
    if (!skMatch) {
      throw new PaymosConfigurationError(
        `${fieldName} must be a valid Paymos API secret starting with sk_test_ or sk_live_ followed by non-empty printable ASCII characters.`,
      );
    }
    const secretEnv = skMatch[1]!.toLowerCase() as "test" | "live";
    if (secretEnv !== expectedEnv) {
      throw new PaymosConfigurationError(
        `${fieldName} environment (${secretEnv}) does not match the paired API key environment (${expectedEnv}).`,
      );
    }
  }
  return value;
}

function isSafeMethod(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

function shouldRetryStatus(method: string, status: number): boolean {
  if (!isSafeMethod(method)) return false;
  return status === 429 || (status >= 500 && status <= 599);
}

function backoffMs(baseDelayMs: number, attempt: number, maxRetryDelayMs: number): number {
  const computed = baseDelayMs * 2 ** Math.max(0, attempt - 1);
  if (!Number.isFinite(computed) || computed > maxRetryDelayMs) {
    return maxRetryDelayMs;
  }
  return Math.max(0, computed);
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  const error = new Error("The operation was aborted.");
  error.name = "AbortError";
  return error;
}

function createTimeoutError(timeoutMs: number): Error {
  const error = new Error(`Request timed out after ${timeoutMs}ms.`);
  error.name = "TimeoutError";
  return error;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  const boundedMs = Math.min(Math.floor(ms), MAX_TIMER_DELAY_MS);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, boundedMs);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function createAttemptSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(createTimeoutError(timeoutMs));
  }, timeoutMs);

  const onExternalAbort = () => {
    clearTimeout(timer);
    controller.abort(externalSignal?.reason ?? createAbortError(externalSignal));
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener("abort", onExternalAbort);
    },
  };
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
  signal: AbortSignal,
): Promise<string> {
  if (signal.aborted) {
    await response.body?.cancel().catch(() => undefined);
    throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
  }

  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxResponseBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new ResponseSizeLimitError(
        `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    const onAbort = () => {
      void reader.cancel(signal.reason).catch(() => undefined);
    };
    signal.addEventListener("abort", onAbort, { once: true });

    try {
      while (true) {
        if (signal.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
        }
        const { done, value } = await reader.read();
        if (signal.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
        }
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new ResponseSizeLimitError(
            `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
          );
        }
        chunks.push(value);
      }
    } finally {
      signal.removeEventListener("abort", onAbort);
      reader.releaseLock();
    }

    if (totalBytes === 0) return "";
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return responseTextDecoder.decode(combined);
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (signal.aborted) {
    throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
  }
  if (buffer.byteLength > maxResponseBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
    );
  }
  return buffer.byteLength === 0 ? "" : responseTextDecoder.decode(buffer);
}

function formatError(error: unknown, secrets: readonly string[]): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSecrets(raw, secrets);
}

function requireNonEmptyField(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function validateReason(reason: unknown): string {
  if (
    typeof reason !== "string" ||
    reason.trim().length === 0 ||
    countUnicodeScalars(reason) > 500
  ) {
    throw new TypeError(
      "Cancellation reason must be a non-empty string of 1 to 500 characters.",
    );
  }
  return reason.trim();
}

function normalizeStatusList<T extends string>(
  status: T | readonly T[] | undefined,
): readonly T[] | undefined {
  if (status === undefined) return undefined;
  if (Array.isArray(status)) {
    return status.length > 0 ? status : undefined;
  }
  return [status as T];
}

function normalizeInvoiceProduct(product: InvoiceProduct): InvoiceProduct {
  if (product === null || typeof product !== "object" || Array.isArray(product)) {
    throw new TypeError("Each invoice product item must be an object.");
  }
  if (typeof product.title !== "string" || product.title.trim() === "") {
    throw new TypeError("Invoice product title must be a non-empty string.");
  }
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new TypeError("Invoice product quantity must be a positive integer.");
  }
  if (
    typeof product.unit_amount !== "string" ||
    !isValidNonNegativeDecimalAmount(product.unit_amount)
  ) {
    throw new TypeError("Invoice product unit_amount must be a non-negative decimal string.");
  }
  const normalized: InvoiceProduct = {
    title: product.title.trim(),
    quantity: product.quantity,
    unit_amount: product.unit_amount.trim(),
  };
  if (product.description !== undefined && product.description !== null) {
    if (typeof product.description !== "string") {
      throw new TypeError("Invoice product description must be a string or null.");
    }
    normalized.description = product.description;
  }
  return normalized;
}

interface CredentialPair {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly env: "test" | "live";
}

/**
 * Canonical Paymos Merchant API v1 HTTP client using HMAC-SHA256 request signing.
 *
 * Security controls:
 * - Strict Payment (`pk_test_*` / `pk_live_*`) and Payout (`rk_test_*` / `rk_live_*`) key validation
 * - Secret environment matching and rejection of swapped key prefixes (`rs_*`, `pk_*`, `rk_*`, `whsec_*`)
 * - Strict anti-SSRF `baseUrl` validation (HTTPS required for live keys even on loopback)
 * - `redirect: "manual"` with fail-closed `3xx` / `opaqueredirect` refusal
 * - Streaming response byte cap (`maxResponseBytes`, default 10 MiB)
 * - Per-attempt `AbortController` total deadline across headers and streaming body
 * - Safe-method (`GET`/`HEAD`/`OPTIONS`) retry only with bounded `Retry-After`
 * - Private credential storage with zero secret echoing across errors, JSON, and `util.inspect`
 */
export class PaymosClient {
  readonly #paymentCreds: CredentialPair | null;
  readonly #payoutCreds: CredentialPair | null;
  readonly baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #maxRetryDelayMs: number;
  readonly #fetchImpl: typeof globalThis.fetch;
  readonly #clock: () => number;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }

    const hasPaymentKey = options.apiKey !== undefined;
    const hasPaymentSecret = options.apiSecret !== undefined;
    if (hasPaymentKey !== hasPaymentSecret) {
      throw new PaymosConfigurationError("apiKey and apiSecret must be provided together.");
    }

    const hasPayoutKey = options.payoutApiKey !== undefined;
    const hasPayoutSecret = options.payoutApiSecret !== undefined;
    if (hasPayoutKey !== hasPayoutSecret) {
      throw new PaymosConfigurationError(
        "payoutApiKey and payoutApiSecret must be provided together.",
      );
    }

    if (!hasPaymentKey && !hasPayoutKey) {
      throw new PaymosConfigurationError(
        "Provide apiKey/apiSecret (Payment pk_*) and/or payoutApiKey/payoutApiSecret (Payout rk_*).",
      );
    }

    let paymentCreds: CredentialPair | null = null;
    let payoutCreds: CredentialPair | null = null;

    if (hasPaymentKey) {
      const parsed = validatePaymentApiKey(options.apiKey);
      const apiSecret = validateApiSecret(options.apiSecret, "apiSecret", parsed.env);
      paymentCreds = { apiKey: parsed.apiKey, apiSecret, env: parsed.env };
    }

    if (hasPayoutKey) {
      const parsed = validatePayoutApiKey(options.payoutApiKey);
      const payoutApiSecret = validateApiSecret(
        options.payoutApiSecret,
        "payoutApiSecret",
        parsed.env,
      );
      payoutCreds = { apiKey: parsed.apiKey, apiSecret: payoutApiSecret, env: parsed.env };
    }

    if (paymentCreds && payoutCreds && paymentCreds.env !== payoutCreds.env) {
      throw new PaymosConfigurationError(
        "Payment and Payout API keys must belong to the same environment (both test or both live).",
      );
    }

    this.#paymentCreds = paymentCreds;
    this.#payoutCreds = payoutCreds;
    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL);

    if (this.keyEnvironment === "live" && new URL(this.baseUrl).protocol !== "https:") {
      throw new PaymosConfigurationError(
        "Live Paymos API keys (pk_live_* / rk_live_*) require an https:// baseUrl; cleartext http:// is prohibited even on loopback.",
      );
    }

    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(this.#timeoutMs) ||
      this.#timeoutMs <= 0 ||
      this.#timeoutMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be a positive integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    this.#maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(this.#maxResponseBytes) || this.#maxResponseBytes <= 0) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive integer.");
    }

    this.#maxRetries = options.retry === false ? 0 : (options.retry?.maxRetries ?? 2);
    this.#baseDelayMs = options.retry === false ? 0 : (options.retry?.baseDelayMs ?? 150);
    this.#maxRetryDelayMs =
      options.retry === false
        ? 0
        : (options.retry?.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS);
    if (!Number.isSafeInteger(this.#maxRetries) || this.#maxRetries < 0) {
      throw new PaymosConfigurationError("retry.maxRetries must be a non-negative integer.");
    }
    if (
      !Number.isSafeInteger(this.#baseDelayMs) ||
      this.#baseDelayMs < 0 ||
      this.#baseDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.baseDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }
    if (
      !Number.isSafeInteger(this.#maxRetryDelayMs) ||
      this.#maxRetryDelayMs < 0 ||
      this.#maxRetryDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.maxRetryDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    const fetchImpl =
      options.fetch ??
      (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Web Fetch implementation is required.");
    }
    this.#fetchImpl = fetchImpl;
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;
  }

  get hasPaymentCredentials(): boolean {
    return this.#paymentCreds !== null;
  }

  get hasPayoutCredentials(): boolean {
    return this.#payoutCreds !== null;
  }

  /**
   * Detected credential environment inspecting BOTH Payment and Payout credentials.
   * Returns `"live"` if either credential is live, `"test"` if test, or `null` otherwise.
   */
  get keyEnvironment(): "test" | "live" | null {
    if (this.#paymentCreds?.env === "live" || this.#payoutCreds?.env === "live") {
      return "live";
    }
    if (this.#paymentCreds?.env === "test" || this.#payoutCreds?.env === "test") {
      return "test";
    }
    return null;
  }

  #allSecrets(): string[] {
    const secrets: string[] = [];
    if (this.#paymentCreds) {
      secrets.push(this.#paymentCreds.apiSecret, this.#paymentCreds.apiKey);
    }
    if (this.#payoutCreds) {
      secrets.push(this.#payoutCreds.apiSecret, this.#payoutCreds.apiKey);
    }
    return secrets;
  }

  #resolveCredentials(kind: "payment" | "payout" | "any"): CredentialPair {
    if (kind === "payment") {
      if (this.#paymentCreds) return this.#paymentCreds;
      throw new PaymosConfigurationError(
        "Payment endpoints require a Paymos Payment API key (pk_test_* or pk_live_*).",
      );
    }
    if (kind === "payout") {
      if (this.#payoutCreds) return this.#payoutCreds;
      throw new PaymosConfigurationError(
        "Payout endpoints require a Paymos Payout API key (rk_test_* or rk_live_*).",
      );
    }
    const creds = this.#paymentCreds ?? this.#payoutCreds;
    if (!creds) {
      throw new PaymosConfigurationError("No Paymos API credentials configured.");
    }
    return creds;
  }

  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      hasPaymentCredentials: this.hasPaymentCredentials,
      hasPayoutCredentials: this.hasPayoutCredentials,
      keyEnvironment: this.keyEnvironment,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
    };
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }

  /**
   * Executes a canonical HMAC-SHA256 signed HTTP request against the Paymos Merchant API (`/v1/*`).
   * Retries safe idempotent methods (`GET`, `HEAD`, `OPTIONS`) only (including transient mid-body drops),
   * never retrying `POST`, `PaymosApiError` non-429/non-5xx, redirects, or `maxResponseBytes` overflow.
   */
  async request<T>(method: string, path: string, options?: RawRequestOptions): Promise<T> {
    if (
      typeof method !== "string" ||
      method.length === 0 ||
      /[\u0000-\u001f\u007f\s]/.test(method) ||
      !/^[A-Za-z]+$/.test(method)
    ) {
      throw new TypeError(
        "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
      );
    }
    if (
      typeof path !== "string" ||
      !PRINTABLE_ASCII_PATH_RE.test(path) ||
      /[?#\\]/.test(path) ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
      ENCODED_TRAVERSAL_RE.test(path)
    ) {
      throw new PaymosConfigurationError(
        "Request path must start with '/' and contain only printable ASCII characters without traversal segments, backslashes, '?', '#', or whitespace.",
      );
    }

    const authenticated = options?.authenticated !== false;
    const creds = authenticated ? this.#resolveCredentials(options?.credentialKind ?? "any") : null;
    const secrets = this.#allSecrets();
    const upperMethod = method.toUpperCase();
    const query = normalizeRawQueryString(options?.query);
    const serializedBody = options?.body === undefined ? "" : JSON.stringify(options.body);
    const bodyText = typeof serializedBody === "string" ? serializedBody : "";
    const externalSignal = options?.signal;
    const url = `${this.baseUrl}${path}${query}`;
    let attempt = 0;

    while (true) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal);
      }

      const headers = new Headers({
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });

      if (creds) {
        const timestamp = Math.floor(this.#clock() / 1000).toString();
        const signed = signRequestHeaders({
          apiKey: creds.apiKey,
          apiSecret: creds.apiSecret,
          timestamp,
          method: upperMethod,
          path,
          query,
          body: bodyText,
        });
        headers.set("Authorization", signed.authorization);
        headers.set(PAYMOS_TIMESTAMP_HEADER, signed.timestamp);
      }

      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const { signal, cleanup } = createAttemptSignal(this.#timeoutMs, externalSignal);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          signal,
          redirect: "manual",
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const fetchFn = this.#fetchImpl;
        const response = await fetchFn(url, init);
        if (externalSignal?.aborted) {
          await response.body?.cancel().catch(() => undefined);
          throw createAbortError(externalSignal);
        }

        // Fail closed on any 3xx or opaque redirect (redirect: "manual" never follows redirects).
        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get("retry-after"),
            this.#clock(),
            this.#maxRetryDelayMs,
          );
          await response.body?.cancel().catch(() => undefined);
          attempt += 1;
          retryDelayMs = Math.min(
            Math.max(backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs), retryAfter ?? 0),
            this.#maxRetryDelayMs,
          );
        } else {
          // Transient mid-body stream/timeout errors bubble to the outer catch so safe methods
          // (GET/HEAD/OPTIONS) can retry cleanly, while ResponseSizeLimitError fails closed immediately.
          const responseText = await readBoundedResponseText(
            response,
            this.#maxResponseBytes,
            signal,
          );

          if (!response.ok) {
            throw buildApiError(response.status, responseText, response.headers, secrets);
          }

          if (responseText === "") {
            return {} as T;
          }

          try {
            return JSON.parse(responseText) as T;
          } catch (error) {
            throw new PaymosError("Paymos API returned invalid JSON.", {
              cause: error,
              secrets,
            });
          }
        }
      } catch (error) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal);
        }
        if (error instanceof ResponseSizeLimitError || error instanceof PaymosError) {
          throw error;
        }
        if (attempt >= this.#maxRetries || !isSafeMethod(upperMethod)) {
          throw new PaymosError(`Paymos request failed: ${formatError(error, secrets)}`, {
            cause: error,
            secrets,
          });
        }
        attempt += 1;
        retryDelayMs = backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs);
      } finally {
        cleanup();
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs, externalSignal);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Invoices
  // ---------------------------------------------------------------------------

  createInvoice(input: CreateInvoiceParams, options?: RequestCallOptions): Promise<Invoice> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Invoice input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Invoice amount must be a positive decimal string (e.g. '47.00').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 128
    ) {
      throw new TypeError("external_order_id must be a non-empty string of 1 to 128 characters.");
    }
    const externalOrderId = input.external_order_id.trim();

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null) {
      if (typeof input.network !== "string") {
        throw new TypeError("network must be a string or null.");
      }
      if (isAcceptedCryptoAsset(currency) && input.network.trim() !== "") {
        payload.network = input.network.trim().toUpperCase();
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new TypeError("customer_fee_percent must be an integer between 0 and 100.");
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (input.client_id !== undefined && input.client_id !== null && input.client_id.trim() !== "") {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new TypeError("products must contain between 1 and 50 items when provided.");
        }
        payload.products = input.products.map(normalizeInvoiceProduct);
      } else {
        throw new TypeError("products must be an array or null.");
      }
    }

    return this.request<Invoice>("POST", "/v1/invoices", {
      body: payload,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getInvoice(invoiceId: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    return this.request<Invoice>("GET", `/v1/invoices/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listInvoices(
    params: ListInvoicesParams = {},
    options?: RequestCallOptions,
  ): Promise<InvoiceListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      limit: params.limit,
      cursor: params.cursor,
      status: normalizeStatusList(params.status),
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    });
    return this.request<InvoiceListPage>("GET", "/v1/invoices", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  cancelInvoice(invoiceId: string, reason: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    const validReason = validateReason(reason);
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  confirmInvoicePayment(
    invoiceId: string,
    input: ConfirmInvoicePaymentParams,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    if (!input || typeof input !== "object") {
      throw new TypeError("Confirm invoice payment input is required.");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/confirm-payment`, {
      body: { currency, network },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  simulateInvoicePayment(
    invoiceId: string,
    stage: PaymosSimulateInvoiceStage,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    if (typeof stage !== "string" || !SIMULATE_INVOICE_STAGE_SET.has(stage)) {
      throw new TypeError(
        `stage must be one of: ${PAYMOS_SIMULATE_INVOICE_STAGES.join(", ")}.`,
      );
    }
    return this.request<Invoice>("POST", `/v1/sandbox/invoices/${segment}/simulate-payment`, {
      body: { stage },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Payment Channels & Deposits
  // ---------------------------------------------------------------------------

  createPaymentChannel(
    input: CreatePaymentChannelParams,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Payment channel input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const externalId = requireNonEmptyField(input.external_id, "external_id");
    return this.request<PaymentChannel>("POST", "/v1/payment-channels", {
      body: { project_id: projectId, external_id: externalId },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("GET", `/v1/payment-channels/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listPaymentChannels(
    params: ListPaymentChannelsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      external_id: params.external_id?.trim() || undefined,
      status: normalizeStatusList(params.status),
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelListPage>("GET", "/v1/payment-channels", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  blockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("POST", `/v1/payment-channels/${segment}/block`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  unblockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("POST", `/v1/payment-channels/${segment}/unblock`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  simulatePaymentChannelDeposit(
    paymentChannelId: string,
    input: SimulatePaymentChannelDepositParams,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    if (!input || typeof input !== "object") {
      throw new TypeError("Simulate deposit input is required.");
    }
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Deposit amount must be a positive decimal string (e.g. '10.50').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    const payload: Record<string, unknown> = { amount, currency, network };
    if (input.stage !== undefined) {
      if (typeof input.stage !== "string" || !SIMULATE_DEPOSIT_STAGE_SET.has(input.stage)) {
        throw new TypeError(
          `stage must be one of: ${PAYMOS_SIMULATE_DEPOSIT_STAGES.join(", ")}.`,
        );
      }
      payload.stage = input.stage;
    }
    return this.request<PaymentChannelDeposit>(
      "POST",
      `/v1/sandbox/payment-channels/${segment}/simulate-deposit`,
      {
        body: payload,
        signal: options?.signal,
        credentialKind: "payment",
      },
    );
  }

  getPaymentChannelDeposit(
    depositId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    const segment = encodePathSegment(depositId, "deposit_id");
    return this.request<PaymentChannelDeposit>("GET", `/v1/payment-channel-deposits/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  readPaymentChannelDeposits(
    params: ReadPaymentChannelDepositsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDepositFeedPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      payment_channel_id: params.payment_channel_id?.trim() || undefined,
      confirmed_from: params.confirmed_from,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelDepositFeedPage>("GET", "/v1/payment-channel-deposits", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Refunds
  // ---------------------------------------------------------------------------

  createRefund(input: CreateRefundParams, options?: RequestCallOptions): Promise<Refund> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Refund input is required.");
    }
    const rawRecord = input as unknown as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
      if (rawRecord[forbidden] !== undefined) {
        throw new TypeError(
          `Refund field '${forbidden}' is rejected by the Paymos API; refund amounts and destinations are server-calculated.`,
        );
      }
    }
    const invoiceId = requireNonEmptyField(input.invoice_id, "invoice_id");
    if (input.mode !== "full" && input.mode !== "overpayment") {
      throw new TypeError("Refund mode must be 'full' or 'overpayment'.");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 200
    ) {
      throw new TypeError(
        "Refund external_order_id must be a non-empty string of 1 to 200 characters.",
      );
    }
    return this.request<Refund>("POST", "/v1/refunds", {
      body: {
        invoice_id: invoiceId,
        mode: input.mode,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getRefund(refundId: string, options?: RequestCallOptions): Promise<Refund> {
    const segment = encodePathSegment(refundId, "refund_id");
    return this.request<Refund>("GET", `/v1/refunds/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listRefunds(
    params: ListRefundsParams = {},
    options?: RequestCallOptions,
  ): Promise<RefundListPage> {
    const query = buildCanonicalQuery({
      invoice_id: params.invoice_id?.trim() || undefined,
      status: normalizeStatusList(params.status),
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<RefundListPage>("GET", "/v1/refunds", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  simulateRefund(
    refundId: string,
    status: PaymosSimulateRefundStatus,
    options?: RequestCallOptions,
  ): Promise<Refund> {
    const segment = encodePathSegment(refundId, "refund_id");
    if (typeof status !== "string" || !SIMULATE_REFUND_STATUS_SET.has(status)) {
      throw new TypeError(
        `status must be one of: ${PAYMOS_SIMULATE_REFUND_STATUSES.join(", ")}.`,
      );
    }
    return this.request<Refund>("POST", `/v1/sandbox/refunds/${segment}/simulate`, {
      body: { status },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payout API (rk_*) — Withdrawals & Balances
  // ---------------------------------------------------------------------------

  createWithdrawal(
    input: CreateWithdrawalParams,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Withdrawal input is required.");
    }
    const destinationAddress = requireNonEmptyField(
      input.destination_address,
      "destination_address",
    );
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    if (isPaymosDepositOnlyNetwork(network)) {
      throw new TypeError(
        `Network '${network}' is deposit-only on Paymos and cannot be used for withdrawals.`,
      );
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Withdrawal amount must be a positive decimal string (e.g. '25.00').");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 200
    ) {
      throw new TypeError(
        "Withdrawal external_order_id must be a non-empty string of 1 to 200 characters.",
      );
    }
    return this.request<Withdrawal>("POST", "/v1/withdrawals", {
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  getWithdrawal(withdrawalId: string, options?: RequestCallOptions): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    return this.request<Withdrawal>("GET", `/v1/withdrawals/${segment}`, {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  listWithdrawals(
    params: ListWithdrawalsParams = {},
    options?: RequestCallOptions,
  ): Promise<WithdrawalListPage> {
    const query = buildCanonicalQuery({
      status: normalizeStatusList(params.status),
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<WithdrawalListPage>("GET", "/v1/withdrawals", {
      query,
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  cancelWithdrawal(
    withdrawalId: string,
    reason: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = validateReason(reason);
    return this.request<Withdrawal>("POST", `/v1/withdrawals/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  simulateWithdrawalCompletion(
    withdrawalId: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    return this.request<Withdrawal>(
      "POST",
      `/v1/sandbox/withdrawals/${segment}/simulate-completion`,
      {
        signal: options?.signal,
        credentialKind: "payout",
      },
    );
  }

  getBalances(options?: RequestCallOptions): Promise<Balance[]> {
    return this.request<Balance[]>("GET", "/v1/balances", {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  // ---------------------------------------------------------------------------
  // System API (unauthenticated)
  // ---------------------------------------------------------------------------

  getTime(options?: RequestCallOptions): Promise<ServerTimeResponse> {
    return this.request<ServerTimeResponse>("GET", "/v1/time", {
      signal: options?.signal,
      authenticated: false,
    });
  }
}
