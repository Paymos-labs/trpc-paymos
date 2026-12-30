import { createHmac, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./constants.js";
import {
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  type PaymosWebhookSignatureFailureReason,
} from "./errors.js";
import type { PaymosWebhookEvent } from "./types.js";
import { isWellFormedUtf8String } from "./utf8.js";

export {
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  type PaymosWebhookSignatureFailureReason,
};

const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;
const DEFAULT_IN_FLIGHT_TTL_MS = 300_000; // 5 minutes
const DEFAULT_PROCESSED_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_DEDUPE_ENTRIES = 10_000;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const SAFE_HEADER_KEY_RE = /^[A-Za-z0-9_-]+$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#";
const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface VerifyPaymosWebhookInput {
  readonly secret: string | null | undefined;
  readonly signatureHeader: string | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
}

export type VerifyPaymosWebhookResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: PaymosWebhookSignatureFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export interface BuildPaymosWebhookSignatureHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly secondarySecret?: string | undefined;
}

/**
 * Discriminated outcome from `PaymosWebhookDedupeStore.tryStart(eventId)`:
 * - `"acquired"`: this caller exclusively owns processing `eventId`
 * - `"processed"`: `eventId` already completed successfully (handler returns `200 { received: true, duplicate: true }`)
 * - `"in_flight"`: another concurrent delivery is currently processing `eventId` (handler returns retryable `503`)
 * - `"overloaded"`: dedupe store is saturated with active in-flight events (handler returns retryable `503`)
 */
export type PaymosWebhookDedupeStartResult =
  | "acquired"
  | "in_flight"
  | "processed"
  | "overloaded";

export interface PaymosWebhookDedupeStore {
  /**
   * Atomically attempts to claim `eventId` for processing.
   * Must distinguish `"acquired"`, `"processed"`, `"in_flight"`, and optional `"overloaded"`.
   */
  tryStart(
    eventId: string,
  ): PaymosWebhookDedupeStartResult | Promise<PaymosWebhookDedupeStartResult>;
  /** Marks a claimed `eventId` as successfully processed. */
  markProcessed(eventId: string): void | Promise<void>;
  /** Releases an in-flight `eventId` after handler failure or non-2xx response so retries succeed. */
  release(eventId: string): void | Promise<void>;
}

export interface InMemoryWebhookDedupeStoreOptions {
  /** Hard ceiling on total tracked entries (`inFlight + processed`). Defaults to `10000`. */
  readonly maxEntries?: number | undefined;
  /** Time-to-live in milliseconds for completed event IDs. Defaults to `86400000` (24 hours). */
  readonly ttlMs?: number | undefined;
  /** Time-to-live in milliseconds for in-flight locks so crashed workers expire cleanly. Defaults to `300000` (5 minutes). */
  readonly inFlightTtlMs?: number | undefined;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  readonly clock?: (() => number) | undefined;
}

/**
 * Race-safe, retry-safe, strictly bounded in-memory webhook deduplication store keyed on verified `event_id`.
 *
 * Uses separate insertion/expiry-ordered maps for `#inFlight` and `#processed` so head pruning is
 * amortized O(1), abandoned in-flight entries expire after `inFlightTtlMs`, and total cardinality
 * never exceeds `maxEntries` (returning `"overloaded"` instead of growing unboundedly).
 *
 * For multi-instance production deployments, supply a shared Redis/Postgres `PaymosWebhookDedupeStore`.
 */
export class InMemoryWebhookDedupeStore implements PaymosWebhookDedupeStore {
  readonly #inFlight = new Map<string, number>();
  readonly #processed = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;

  constructor(options: InMemoryWebhookDedupeStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new PaymosConfigurationError("InMemoryWebhookDedupeStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new PaymosConfigurationError("InMemoryWebhookDedupeStore clock must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUPE_ENTRIES;
    this.#ttlMs = options.ttlMs ?? DEFAULT_PROCESSED_TTL_MS;
    this.#inFlightTtlMs = options.inFlightTtlMs ?? DEFAULT_IN_FLIGHT_TTL_MS;
    this.#clock = options.clock ?? Date.now;
    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new PaymosConfigurationError("maxEntries must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new PaymosConfigurationError("ttlMs must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new PaymosConfigurationError("inFlightTtlMs must be a positive integer.");
    }
  }

  #pruneMapHead(map: Map<string, number>, nowMs: number): void {
    for (const [id, expiresAtMs] of map) {
      if (expiresAtMs <= nowMs) {
        map.delete(id);
      } else {
        // Maps maintain monotonic insertion/expiry order, so we can stop immediately.
        break;
      }
    }
  }

  #pruneExpired(nowMs: number): void {
    this.#pruneMapHead(this.#inFlight, nowMs);
    this.#pruneMapHead(this.#processed, nowMs);
  }

  #evictProcessedToMakeRoom(): void {
    while (
      this.#inFlight.size + this.#processed.size >= this.#maxEntries &&
      this.#processed.size > 0
    ) {
      const oldestKey = this.#processed.keys().next().value;
      if (oldestKey === undefined) break;
      this.#processed.delete(oldestKey);
    }
  }

  tryStart(eventId: string): PaymosWebhookDedupeStartResult {
    const nowMs = this.#clock();
    this.#pruneExpired(nowMs);

    if (this.#processed.has(eventId)) {
      return "processed";
    }
    if (this.#inFlight.has(eventId)) {
      return "in_flight";
    }

    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictProcessedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      return "overloaded";
    }

    this.#inFlight.set(eventId, nowMs + this.#inFlightTtlMs);
    return "acquired";
  }

  markProcessed(eventId: string): void {
    const nowMs = this.#clock();
    this.#inFlight.delete(eventId);
    this.#pruneExpired(nowMs);
    // Delete before re-inserting so #processed stays monotonically ordered by expiresAtMs.
    this.#processed.delete(eventId);
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictProcessedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size < this.#maxEntries) {
      this.#processed.set(eventId, nowMs + this.#ttlMs);
    }
  }

  release(eventId: string): void {
    this.#inFlight.delete(eventId);
  }

  get size(): number {
    return this.#inFlight.size + this.#processed.size;
  }

  get inFlightCount(): number {
    return this.#inFlight.size;
  }

  get processedCount(): number {
    return this.#processed.size;
  }
}

function toBuffer(rawBody: unknown): Buffer | null {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  return null;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`).
 * Fails closed on empty/oversized headers, spaces around `=`, malformed segments,
 * duplicate/leading-zero/non-integer `t=`, non-64-hex `v1=` entries, or missing `v1=`.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const trimmedPart = rawPart.trim();
    if (trimmedPart === "") {
      return null;
    }
    const separator = trimmedPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    // Reject spaces around '=' by not trimming key/value individually.
    const key = trimmedPart.slice(0, separator);
    const value = trimmedPart.slice(separator + 1);
    if (key === "" || value === "" || !SAFE_HEADER_KEY_RE.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp < 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError("Webhook timestamp must be a non-negative integer Unix timestamp.");
  }
  const bodyBuf = toBuffer(rawBody);
  if (bodyBuf === null) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }
  return createHmac("sha256", secret)
    .update(`${timestamp}.`, "utf8")
    .update(bodyBuf)
    .digest("hex");
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`),
 * optionally including a secondary `v1=` signature to test secret rotation.
 */
export function buildPaymosWebhookSignatureHeader(
  input: BuildPaymosWebhookSignatureHeaderInput,
): string {
  const primary = signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (input.secondarySecret !== undefined && input.secondarySecret.trim() !== "") {
    const secondary = signPaymosWebhookPayload(
      input.secondarySecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`) fail-closed
 * using constant-time `crypto.timingSafeEqual`. Supports dual-`v1=` secret rotation and a bounded
 * replay window (`0..86400s`, default `300s`).
 */
export function verifyPaymosWebhook(input: VerifyPaymosWebhookInput): VerifyPaymosWebhookResult {
  if (typeof input.secret !== "string" || input.secret.trim() === "") {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  const bodyBuf = toBuffer(input.rawBody);
  if (bodyBuf === null) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
    return {
      valid: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const expected = createHmac("sha256", input.secret)
    .update(`${parsed.timestamp}.`, "utf8")
    .update(bodyBuf)
    .digest();

  let matchedIndex = -1;
  let matchedSignature = "";

  // Compare every candidate in constant time to avoid index timing leaks.
  for (let i = 0; i < parsed.signatures.length; i += 1) {
    const candidateHex = parsed.signatures[i]!;
    if (!HEX_64_RE.test(candidateHex)) {
      continue;
    }
    const candidate = Buffer.from(candidateHex, "hex");
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      if (matchedIndex === -1) {
        matchedIndex = i;
        matchedSignature = candidateHex.toLowerCase();
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Throws `PaymosWebhookSignatureError` if webhook signature verification fails.
 */
export function assertPaymosWebhookSignature(
  input: VerifyPaymosWebhookInput,
): Extract<VerifyPaymosWebhookResult, { valid: true }> {
  const result = verifyPaymosWebhook(input);
  if (!result.valid) {
    throw new PaymosWebhookSignatureError(result.reason, result.message);
  }
  return result;
}

function isValidWebhookEnvelope(value: unknown): value is PaymosWebhookEvent {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj.event_id !== "string" || obj.event_id.trim() === "") {
    return false;
  }
  if (typeof obj.event_type !== "string" || obj.event_type.trim() === "") {
    return false;
  }
  if (typeof obj.version !== "number" || !Number.isSafeInteger(obj.version) || obj.version < 1) {
    return false;
  }
  if (
    typeof obj.occurred_at !== "number" ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    return false;
  }
  if (obj.data === null || typeof obj.data !== "object" || Array.isArray(obj.data)) {
    return false;
  }
  return true;
}

function decodeAndParseEnvelope<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
): { readonly rawBodyText: string; readonly event: PaymosWebhookEvent<TData> } {
  let rawBodyText: string;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      throw new PaymosWebhookPayloadError(
        "invalid_utf8",
        "Webhook body contains invalid UTF-8 (unpaired surrogate code units).",
      );
    }
    rawBodyText = rawBody;
  } else {
    try {
      rawBodyText = strictUtf8Decoder.decode(rawBody);
    } catch {
      throw new PaymosWebhookPayloadError("invalid_utf8", "Webhook body is not valid UTF-8.");
    }
  }

  let parsed: unknown;
  try {
    const jsonText = rawBodyText.startsWith("\uFEFF") ? rawBodyText.slice(1) : rawBodyText;
    parsed = JSON.parse(jsonText);
  } catch {
    throw new PaymosWebhookPayloadError("invalid_json", "Webhook body is not valid JSON.");
  }

  if (!isValidWebhookEnvelope(parsed)) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      "Webhook payload must be a JSON object with event_id, event_type, version, occurred_at, and data.",
    );
  }

  return { rawBodyText, event: parsed as PaymosWebhookEvent<TData> };
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over the exact raw bytes first,
 * then strictly decodes UTF-8 (rejecting unpaired UTF-16 surrogates and invalid byte sequences),
 * parses JSON, and validates the Paymos webhook envelope.
 */
export function constructPaymosWebhookEvent<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): PaymosWebhookEvent<TData> {
  assertPaymosWebhookSignature(input);
  return decodeAndParseEnvelope<TData>(input.rawBody).event;
}

// ---------------------------------------------------------------------------
// Standard Web Fetch Webhook Route Handler (Next.js App Router, Hono, Workers+nodejs_compat, Bun, Node)
// ---------------------------------------------------------------------------

export type PaymosWebhookHandlerProblemCode =
  | "method_not_allowed"
  | "invalid_signature"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_skew"
  | "environment_mismatch"
  | "payload_too_large"
  | "invalid_utf8"
  | "invalid_json"
  | "invalid_payload"
  | "webhook_handler_error"
  | "event_in_flight"
  | "webhook_overloaded";

type ProblemStatus = 400 | 401 | 403 | 405 | 413 | 500 | 503;

interface PublicProblemSpec {
  readonly status: ProblemStatus;
  readonly title: string;
  readonly code: PaymosWebhookHandlerProblemCode;
  readonly detail: string;
}

const PUBLIC_PROBLEMS: Readonly<Record<PaymosWebhookHandlerProblemCode, PublicProblemSpec>> = {
  method_not_allowed: {
    status: 405,
    title: "Method Not Allowed",
    code: "method_not_allowed",
    detail: "Paymos webhook endpoint only accepts POST requests.",
  },
  invalid_signature: {
    status: 401,
    title: "Unauthorized",
    code: "invalid_signature",
    detail: "Webhook signature verification failed.",
  },
  missing_signature: {
    status: 401,
    title: "Unauthorized",
    code: "missing_signature",
    detail: "Missing webhook signature header.",
  },
  malformed_header: {
    status: 401,
    title: "Unauthorized",
    code: "malformed_header",
    detail: "Malformed webhook signature header.",
  },
  timestamp_skew: {
    status: 401,
    title: "Unauthorized",
    code: "timestamp_skew",
    detail: "Webhook timestamp is outside the allowed replay window.",
  },
  environment_mismatch: {
    status: 403,
    title: "Forbidden",
    code: "environment_mismatch",
    detail: "Webhook event environment does not match the signing secret environment.",
  },
  payload_too_large: {
    status: 413,
    title: "Payload Too Large",
    code: "payload_too_large",
    detail: "Webhook payload exceeds the maximum allowed size.",
  },
  invalid_utf8: {
    status: 400,
    title: "Bad Request",
    code: "invalid_utf8",
    detail: "Webhook body is not valid UTF-8.",
  },
  invalid_json: {
    status: 400,
    title: "Bad Request",
    code: "invalid_json",
    detail: "Webhook body is not valid JSON.",
  },
  invalid_payload: {
    status: 400,
    title: "Bad Request",
    code: "invalid_payload",
    detail: "Invalid webhook payload.",
  },
  webhook_handler_error: {
    status: 500,
    title: "Internal Server Error",
    code: "webhook_handler_error",
    detail: "Webhook handler failed.",
  },
  event_in_flight: {
    status: 503,
    title: "Service Unavailable",
    code: "event_in_flight",
    detail: "Webhook event is already being processed; retry shortly.",
  },
  webhook_overloaded: {
    status: 503,
    title: "Service Unavailable",
    code: "webhook_overloaded",
    detail: "Webhook processor is temporarily at capacity; retry shortly.",
  },
};

function mapSignatureReasonToProblemCode(
  reason: PaymosWebhookSignatureFailureReason,
): PaymosWebhookHandlerProblemCode {
  switch (reason) {
    case "missing_signature":
      return "missing_signature";
    case "malformed_header":
      return "malformed_header";
    case "timestamp_skew":
      return "timestamp_skew";
    // Mask internal secret/clock/tolerance errors as generic invalid_signature on HTTP responses.
    case "empty_secret":
    case "invalid_tolerance":
    case "invalid_timestamp":
    case "invalid_body":
    case "signature_mismatch":
      return "invalid_signature";
  }
}

function buildProblemResponse(
  problemCode: PaymosWebhookHandlerProblemCode,
  extraHeaders?: Record<string, string>,
): Response {
  const spec = PUBLIC_PROBLEMS[problemCode];
  const headers: Record<string, string> = {
    "content-type": "application/problem+json; charset=utf-8",
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    ...extraHeaders,
  };
  return new Response(
    JSON.stringify({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${spec.code}`,
      title: spec.title,
      status: spec.status,
      detail: spec.detail,
      code: spec.code,
    }),
    { status: spec.status, headers },
  );
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Webhook payload exceeds the maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

async function cancelBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

async function readBoundedRawBytes(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  const buffer = new Uint8Array(await request.arrayBuffer());
  if (buffer.byteLength > maxBodyBytes) {
    throw new PayloadTooLargeError();
  }
  return buffer;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookHandlerContext {
  readonly request: Request;
  readonly rawBody: string;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
}

export type PaymosWebhookSecretResolver =
  | string
  | readonly string[]
  | null
  | undefined
  | ((
      request: Request,
    ) =>
      | string
      | readonly string[]
      | null
      | undefined
      | Promise<string | readonly string[] | null | undefined>);

function inferExpectedIsTestFromWebhookSecret(secret: string | null | undefined): boolean | null {
  if (typeof secret !== "string") {
    return null;
  }
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_live_")) {
    return false;
  }
  if (trimmed.startsWith("whsec_test_")) {
    return true;
  }
  return null;
}

function collectCandidateWebhookSecrets(
  secret: string | readonly string[] | null | undefined,
): string[] | null {
  const unique: string[] = [];
  const seen = new Set<string>();
  const add = (value: unknown): boolean => {
    if (typeof value !== "string" || value.trim() === "") {
      return false;
    }
    if (!seen.has(value)) {
      seen.add(value);
      unique.push(value);
    }
    return true;
  };
  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0) return null;
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else {
    return null;
  }
  return unique.length > 0 ? unique : null;
}

type VerifyPaymosWebhookWithMatchedSecretResult =
  | (Extract<VerifyPaymosWebhookResult, { valid: true }> & { readonly matchedSecret: string })
  | Extract<VerifyPaymosWebhookResult, { valid: false }>;

function verifyPaymosWebhookWithMatchedSecret(input: {
  readonly secret: string | readonly string[] | null | undefined;
  readonly signatureHeader: string | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
}): VerifyPaymosWebhookWithMatchedSecretResult {
  const candidateSecrets = collectCandidateWebhookSecrets(input.secret);
  if (!candidateSecrets) {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  const bodyBuf = toBuffer(input.rawBody);
  if (bodyBuf === null) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
    return {
      valid: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const candidateBuffers = parsed.signatures.map((hex) =>
    HEX_64_RE.test(hex) ? Buffer.from(hex, "hex") : null,
  );

  let matchedIndex = -1;
  let matchedSignature = "";
  let matchedSecret = "";

  // Evaluate every (secret, signature) pair in constant time without early exit.
  for (const secret of candidateSecrets) {
    const expected = createHmac("sha256", secret)
      .update(`${parsed.timestamp}.`, "utf8")
      .update(bodyBuf)
      .digest();
    for (let i = 0; i < parsed.signatures.length; i += 1) {
      const candidate = candidateBuffers[i];
      if (candidate !== null && candidate !== undefined && candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        if (matchedIndex === -1) {
          matchedIndex = i;
          matchedSignature = parsed.signatures[i]!.toLowerCase();
          matchedSecret = secret;
        }
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
      matchedSecret,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

export interface CreatePaymosWebhookHandlerOptions<TData = Record<string, unknown>> {
  /** Paymos webhook signing secret (`whsec_*`) or async resolver. Fails closed (`401`) if missing. */
  readonly secret: PaymosWebhookSecretResolver;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Header carrying the Paymos signature. Defaults to `"X-Webhook-Signature"`. */
  readonly signatureHeader?: string | undefined;
  /** Maximum raw request body size in bytes before returning HTTP `413`. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
  /** Optional deterministic clock returning Unix seconds (or fixed number) for tests. */
  readonly nowSeconds?: number | (() => number) | undefined;
  /**
   * Event deduplication store keyed on verified `event.event_id` (never the unsigned `X-Webhook-Id` header).
   * Defaults to a bounded `InMemoryWebhookDedupeStore`. Pass `false` to disable built-in deduplication
   * if your `onEvent` callback handles idempotency in your database directly.
   */
  readonly dedupeStore?: PaymosWebhookDedupeStore | false | undefined;
  /**
   * Invoked ONLY after raw-body HMAC verification, UTF-8/JSON envelope validation, and deduplication succeed.
   * Returning `undefined` or a 2xx `Response` commits the event as processed; returning a non-2xx `Response`
   * or throwing releases the in-flight claim so Paymos retries can re-process the event safely.
   */
  readonly onEvent: (
    event: PaymosWebhookEvent<TData>,
    context: PaymosWebhookHandlerContext,
  ) => Response | void | Promise<Response | void>;
  /**
   * Optional server-side observability hook invoked when `onEvent` or the dedupe store throws.
   * Never affects the client-safe RFC 9457 error response returned to the caller.
   */
  readonly onHandlerError?: ((error: unknown, event: PaymosWebhookEvent<TData>) => void) | undefined;
}

/**
 * Creates a standards-based Web Fetch `(request: Request) => Promise<Response>` handler for Paymos webhooks.
 * Works alongside tRPC's fetch adapter in Next.js App Router, Hono, Cloudflare Workers (with `nodejs_compat`),
 * Bun, and Node.js.
 *
 * All error responses strictly conform to RFC 9457 (`application/problem+json; charset=utf-8`)
 * and never forward internal exceptions, stack traces, or credentials.
 */
export function createPaymosWebhookHandler<TData = Record<string, unknown>>(
  options: CreatePaymosWebhookHandlerOptions<TData>,
): (request: Request) => Promise<Response> {
  if (!options || typeof options !== "object" || typeof options.onEvent !== "function") {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() requires an onEvent(event, context) callback.",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `createPaymosWebhookHandler() toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  let headerName: string = PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (options.signatureHeader !== undefined) {
    if (
      typeof options.signatureHeader !== "string" ||
      !RFC7230_TOKEN_RE.test(options.signatureHeader)
    ) {
      throw new PaymosConfigurationError(
        "createPaymosWebhookHandler() signatureHeader must be a valid RFC 7230 header token.",
      );
    }
    headerName = options.signatureHeader;
  }

  const dedupeStore: PaymosWebhookDedupeStore | null =
    options.dedupeStore === false
      ? null
      : (options.dedupeStore ?? new InMemoryWebhookDedupeStore());

  return async (request: Request): Promise<Response> => {
    if (request.method.toUpperCase() !== "POST") {
      await cancelBodySafely(request);
      return buildProblemResponse("method_not_allowed", { allow: "POST" });
    }

    // 1. Resolve signing secret fail-closed before reading request body.
    let resolvedSecret: string | readonly string[] | null | undefined;
    try {
      resolvedSecret =
        typeof options.secret === "function" ? await options.secret(request) : options.secret;
    } catch {
      resolvedSecret = undefined;
    }
    if (!collectCandidateWebhookSecrets(resolvedSecret)) {
      await cancelBodySafely(request);
      return buildProblemResponse("invalid_signature");
    }

    // 2. Reject declared Content-Length > maxBodyBytes before reading body.
    const declaredLength = request.headers.get("content-length");
    if (
      declaredLength !== null &&
      /^\d+$/.test(declaredLength.trim()) &&
      Number(declaredLength.trim()) > maxBodyBytes
    ) {
      await cancelBodySafely(request);
      return buildProblemResponse("payload_too_large");
    }

    // 3. Reject missing/malformed signature header or out-of-window timestamp before reading body.
    const signatureHeader = request.headers.get(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      await cancelBodySafely(request);
      return buildProblemResponse("missing_signature");
    }

    const parsedHeader = parsePaymosWebhookSignatureHeader(signatureHeader);
    if (!parsedHeader) {
      await cancelBodySafely(request);
      return buildProblemResponse("malformed_header");
    }

    let nowSeconds: number;
    if (typeof options.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds();
      } catch {
        await cancelBodySafely(request);
        return buildProblemResponse("invalid_signature");
      }
    } else {
      nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    }

    if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
      await cancelBodySafely(request);
      return buildProblemResponse("invalid_signature");
    }

    if (Math.abs(nowSeconds - parsedHeader.timestamp) > toleranceSeconds) {
      await cancelBodySafely(request);
      return buildProblemResponse("timestamp_skew");
    }

    // 4. Read exact raw bytes within streaming maxBodyBytes bound.
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (readErr) {
      if (readErr instanceof PayloadTooLargeError) {
        return buildProblemResponse("payload_too_large");
      }
      return buildProblemResponse("invalid_payload");
    }

    // 5. Verify HMAC-SHA256 over exact raw bytes with crypto.timingSafeEqual.
    const verification = verifyPaymosWebhookWithMatchedSecret({
      secret: resolvedSecret,
      signatureHeader,
      rawBody: rawBytes,
      nowSeconds,
      toleranceSeconds,
    });
    if (!verification.valid) {
      const { reason } = verification;
      const failureCode = mapSignatureReasonToProblemCode(reason);
      return buildProblemResponse(failureCode);
    }

    // 6. Strictly decode UTF-8, parse JSON, and validate the Paymos webhook envelope.
    let rawBody: string;
    let event: PaymosWebhookEvent<TData>;
    try {
      const decoded = decodeAndParseEnvelope<TData>(rawBytes);
      rawBody = decoded.rawBodyText;
      event = decoded.event;
    } catch (parseErr) {
      if (parseErr instanceof PaymosWebhookPayloadError) {
        return buildProblemResponse(parseErr.reason);
      }
      return buildProblemResponse("invalid_payload");
    }

    // 6b. Enforce explicit signing-secret prefix (`whsec_live_` / `whsec_test_`) vs strict boolean
    //     `data.is_test` strictly BEFORE deduplication acquisition and downstream dispatch.
    const expectedIsTest = inferExpectedIsTestFromWebhookSecret(verification.matchedSecret);
    if (expectedIsTest !== null) {
      const dataObj = event.data as Record<string, unknown>;
      if (
        !Object.prototype.hasOwnProperty.call(dataObj, "is_test") ||
        typeof dataObj.is_test !== "boolean" ||
        dataObj.is_test !== expectedIsTest
      ) {
        return buildProblemResponse("environment_mismatch");
      }
    }

    // 7. Deduplicate on signed event.event_id:
    //    - "processed"  -> 200 duplicate acknowledgement
    //    - "in_flight"  -> retryable RFC 9457 503 (Retry-After: 5) so paid events are NEVER lost if worker #1 fails
    //    - "overloaded" -> retryable RFC 9457 503 (Retry-After: 5) enforcing bounded memory
    let claimed = false;
    if (dedupeStore) {
      let startState: PaymosWebhookDedupeStartResult;
      try {
        startState = await dedupeStore.tryStart(event.event_id);
      } catch (storeErr) {
        try {
          options.onHandlerError?.(storeErr, event);
        } catch {
          // Ignore observer errors.
        }
        return buildProblemResponse("webhook_handler_error");
      }

      if (startState === "processed") {
        return new Response(JSON.stringify({ received: true, duplicate: true }), {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-content-type-options": "nosniff",
            "cache-control": "no-store",
          },
        });
      }
      if (startState === "in_flight") {
        return buildProblemResponse("event_in_flight", { "retry-after": "5" });
      }
      if (startState === "overloaded") {
        return buildProblemResponse("webhook_overloaded", { "retry-after": "5" });
      }
      if (startState !== "acquired") {
        try {
          options.onHandlerError?.(
            new PaymosError("Webhook dedupe store returned an unexpected tryStart() state."),
            event,
          );
        } catch {
          // Ignore observer errors.
        }
        return buildProblemResponse("webhook_handler_error");
      }
      claimed = true;
    }

    // 8. Invoke user handler with strict release-on-failure / release-on-non-2xx semantics.
    const context: PaymosWebhookHandlerContext = {
      request,
      rawBody,
      rawBytes,
      verification: {
        timestamp: verification.timestamp,
        matchedSignature: verification.matchedSignature,
        matchedIndex: verification.matchedIndex,
        signatureCount: verification.signatureCount,
        skewSeconds: verification.skewSeconds,
      },
    };

    let result: Response | void;
    try {
      result = await options.onEvent(event, context);
    } catch (handlerErr) {
      if (dedupeStore && claimed) {
        await Promise.resolve(dedupeStore.release(event.event_id)).catch(() => undefined);
      }
      try {
        options.onHandlerError?.(handlerErr, event);
      } catch {
        // Never allow observer errors to disrupt the safe 500 RFC 9457 response.
      }
      return buildProblemResponse("webhook_handler_error");
    }

    // If onEvent explicitly returned a non-2xx Response (e.g., 500 or 503), release the claim
    // rather than marking the event processed so Paymos retries cleanly.
    if (result instanceof Response && (result.status < 200 || result.status >= 300)) {
      if (dedupeStore && claimed) {
        await Promise.resolve(dedupeStore.release(event.event_id)).catch(() => undefined);
      }
      return result;
    }

    // onEvent succeeded (void or 2xx Response). Isolate markProcessed() so a dedupe store write
    // error after successful business processing neither releases the claim nor causes duplicate retries.
    if (dedupeStore && claimed) {
      try {
        await dedupeStore.markProcessed(event.event_id);
      } catch (markErr) {
        try {
          options.onHandlerError?.(markErr, event);
        } catch {
          // Ignore observer errors.
        }
      }
    }

    if (result instanceof Response) {
      return result;
    }
    return new Response(JSON.stringify({ received: true }), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      },
    });
  };
}
