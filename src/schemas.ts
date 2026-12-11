import { z } from "zod";
import type { ZodType } from "zod";
import {
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_REFUND_MODES,
  PAYMOS_REFUND_STATUSES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  isPaymosCryptoAsset,
  isPaymosDepositOnlyNetwork,
  isPaymosWithdrawalNetwork,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosFiatCurrency,
  type PaymosInvoiceStatus,
  type PaymosPaymentChannelDepositStatus,
  type PaymosPaymentChannelNetworkStatus,
  type PaymosPaymentChannelStatus,
  type PaymosRefundMode,
  type PaymosRefundStatus,
  type PaymosSimulateDepositStage,
  type PaymosSimulateInvoiceStage,
  type PaymosSimulateRefundStatus,
  type PaymosStablecoin,
  type PaymosWebhookEventType,
  type PaymosWithdrawalNetwork,
  type PaymosWithdrawalStatus,
} from "./constants.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

export * from "./constants.js";
export { countUnicodeScalars, isWellFormedUtf8String };

/** Max Unix timestamp in seconds (`9999-12-31T23:59:59Z`) matching Paymos backend bounds. */
export const MAX_PAYMOS_UNIX_TIMESTAMP = 253_402_300_799;

/**
 * Zod v3 (`^3.24.0`), Zod v4 (`^4.0.0`), Standard Schema v1, and tRPC v11 compatible schema
 * type backed by single-arg `ZodType<TOutput>` so all Zod combinators (`z.object`, `z.array`,
 * `z.optional`, `z.nullable`, `z.union`, `z.record`, `z.infer`, `z.input`, `z.output`) and
 * tRPC `.input(...)` work identically across Zod v3 and Zod v4 without leaking version-specific
 * internal class types into `.d.ts` declarations.
 */
export type PaymosSchema<TOutput> = ZodType<TOutput> & {
  readonly _output: TOutput;
  readonly _input: TOutput;
  readonly _zod: {
    readonly output: TOutput;
    readonly input: TOutput;
  };
};

function asPaymosSchema<TOutput>(schema: unknown): PaymosSchema<TOutput> {
  return schema as PaymosSchema<TOutput>;
}

// ---------------------------------------------------------------------------
// Explicit Plain TypeScript Input / Value Types (Zero Zod-Internal Dependency)
// ---------------------------------------------------------------------------

export interface InvoiceProductInput {
  title: string;
  description?: string | null | undefined;
  quantity: number;
  unit_amount: string;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: PaymosCurrency;
  external_order_id: string;
  network?: PaymosDepositNetwork | null | undefined;
  customer_fee_percent?: number | null | undefined;
  client_id?: string | null | undefined;
  products?: InvoiceProductInput[] | null | undefined;
}

export interface GetInvoiceInput {
  invoice_id: string;
}

export type ListInvoicesInput =
  | {
      project_id?: string | undefined;
      limit?: number | undefined;
      cursor?: string | undefined;
      status?: PaymosInvoiceStatus | PaymosInvoiceStatus[] | undefined;
      external_order_id?: string | undefined;
      created_from?: number | undefined;
      created_to?: number | undefined;
    }
  | undefined;

export interface CancelInvoiceInput {
  invoice_id: string;
  reason: string;
}

export interface ConfirmInvoicePaymentInput {
  invoice_id: string;
  currency: PaymosCryptoAsset;
  network: PaymosDepositNetwork;
}

export interface SimulateInvoicePaymentInput {
  invoice_id: string;
  stage: PaymosSimulateInvoiceStage;
}

export interface CreatePaymentChannelInput {
  project_id: string;
  external_id: string;
}

export interface GetPaymentChannelInput {
  payment_channel_id: string;
}

export type ListPaymentChannelsInput =
  | {
      project_id?: string | undefined;
      external_id?: string | undefined;
      status?: PaymosPaymentChannelStatus | PaymosPaymentChannelStatus[] | undefined;
      limit?: number | undefined;
      cursor?: string | undefined;
    }
  | undefined;

export interface BlockPaymentChannelInput {
  payment_channel_id: string;
}

export interface UnblockPaymentChannelInput {
  payment_channel_id: string;
}

export interface SimulatePaymentChannelDepositInput {
  payment_channel_id: string;
  amount: string;
  currency: PaymosCryptoAsset;
  network: PaymosDepositNetwork;
  stage?: PaymosSimulateDepositStage | undefined;
}

export interface GetPaymentChannelDepositInput {
  deposit_id: string;
}

export type ReadPaymentChannelDepositsInput =
  | {
      project_id?: string | undefined;
      payment_channel_id?: string | undefined;
      confirmed_from?: number | undefined;
      limit?: number | undefined;
      cursor?: string | undefined;
    }
  | undefined;

export interface CreateRefundInput {
  invoice_id: string;
  mode: PaymosRefundMode;
  external_order_id: string;
}

export interface GetRefundInput {
  refund_id: string;
}

export type ListRefundsInput =
  | {
      invoice_id?: string | undefined;
      status?: PaymosRefundStatus | PaymosRefundStatus[] | undefined;
      created_from?: string | undefined;
      created_to?: string | undefined;
      cursor?: string | undefined;
      limit?: number | undefined;
    }
  | undefined;

export interface SimulateRefundInput {
  refund_id: string;
  status: PaymosSimulateRefundStatus;
}

export interface CreateWithdrawalInput {
  destination_address: string;
  network: PaymosWithdrawalNetwork;
  currency: PaymosCryptoAsset;
  amount: string;
  external_order_id: string;
}

export interface GetWithdrawalInput {
  withdrawal_id: string;
}

export type ListWithdrawalsInput =
  | {
      limit?: number | undefined;
      cursor?: string | undefined;
      status?: PaymosWithdrawalStatus | PaymosWithdrawalStatus[] | undefined;
      external_order_id?: string | undefined;
      created_from?: number | undefined;
      created_to?: number | undefined;
    }
  | undefined;

export interface CancelWithdrawalInput {
  withdrawal_id: string;
  reason: string;
}

export interface SimulateWithdrawalCompletionInput {
  withdrawal_id: string;
}

export interface PaymosWebhookEnvelopeInput {
  event_id: string;
  event_type: string;
  version: number;
  occurred_at: number;
  data: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Validation Helpers
// ---------------------------------------------------------------------------

const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const SIGNED_DECIMAL_AMOUNT_RE = /^-?(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const MULTILINE_CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const WHITESPACE_OR_CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\s]/;
const PRINTABLE_ASCII_NO_SPACE_RE = /^[\x21-\x7e]+$/;
const RFC3339_TIMESTAMP_RE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))$/;

function daysInUtcMonth(year: number, month: number): number {
  switch (month) {
    case 2: {
      const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
      return isLeap ? 29 : 28;
    }
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function isValidRfc3339Timestamp(value: string): boolean {
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInUtcMonth(year, month)) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;

  if (match[7] === undefined) {
    const offsetHour = Number(match[9]);
    const offsetMinute = Number(match[10]);
    if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) {
      return false;
    }
  }

  return !Number.isNaN(Date.parse(value));
}

function createUtf8BoundedTextSchema(options: {
  readonly label: string;
  readonly maxScalars: number;
  readonly allowMultiline?: boolean;
}) {
  const disallowedControlRe = options.allowMultiline
    ? MULTILINE_CONTROL_CHARS_RE
    : CONTROL_CHARS_RE;

  return z.string().superRefine((value, ctx) => {
    if (!isWellFormedUtf8String(value)) {
      ctx.addIssue({
        code: "custom",
        message: `${options.label} must be valid UTF-8 without lone surrogate code units.`,
      });
      return;
    }
    if (disallowedControlRe.test(value)) {
      ctx.addIssue({
        code: "custom",
        message: `${options.label} must not contain control characters.`,
      });
      return;
    }
    if (value.trim().length === 0) {
      ctx.addIssue({
        code: "custom",
        message: `${options.label} must not be empty or whitespace-only.`,
      });
      return;
    }
    if (countUnicodeScalars(value) > options.maxScalars) {
      ctx.addIssue({
        code: "custom",
        message: `${options.label} must be at most ${options.maxScalars} characters.`,
      });
    }
  });
}

function createPrefixedIdSchema(prefix: string, label: string) {
  const pattern = new RegExp(`^${prefix}_[A-Za-z0-9_-]{1,64}$`);
  return z
    .string()
    .regex(
      pattern,
      `${label} must start with '${prefix}_' followed by 1 to 64 URL-safe identifier characters.`,
    );
}

function checkUniqueStatusFilter<T extends string>(
  status: T | readonly T[] | undefined,
  ctx: {
    addIssue(issue: {
      code: "custom";
      path?: (string | number)[];
      message: string;
    }): void;
  },
): void {
  if (!Array.isArray(status)) return;
  const seen = new Set<string>();
  for (const s of status) {
    if (seen.has(s)) {
      ctx.addIssue({
        code: "custom",
        path: ["status"],
        message: `Duplicate status filter '${s}' is not allowed.`,
      });
      return;
    }
    seen.add(s);
  }
}

// ---------------------------------------------------------------------------
// Primitive Schemas (Internal Zod builders + Public PaymosSchema exports)
// ---------------------------------------------------------------------------

const _PaymosAmountSchema = z.string().superRefine((value, ctx) => {
  if (!DECIMAL_AMOUNT_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        'Amount must be a positive decimal string with 1..20 integer digits and 0..18 fractional digits (for example "10.00").',
    });
    return;
  }
  if (!NON_ZERO_DIGIT_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message: "Amount must be strictly greater than zero.",
    });
  }
});

const _PaymosNonNegativeAmountSchema = z.string().superRefine((value, ctx) => {
  if (!DECIMAL_AMOUNT_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        'Amount must be a non-negative decimal string with 1..20 integer digits and 0..18 fractional digits (for example "0.00" or "10.00").',
    });
  }
});

const _PaymosSignedAmountSchema = z.string().superRefine((value, ctx) => {
  if (!SIGNED_DECIMAL_AMOUNT_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        'Amount must be a signed decimal string with optional leading "-", 1..20 integer digits, and 0..18 fractional digits.',
    });
    return;
  }
  if (value.startsWith("-") && !NON_ZERO_DIGIT_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message: "Negative zero is not a valid canonical decimal amount.",
    });
  }
});

const _PaymosStablecoinSchema = z.enum(PAYMOS_STABLECOINS);
const _PaymosCryptoAssetSchema = z.enum(PAYMOS_CRYPTO_ASSETS);
const _PaymosFiatCurrencySchema = z.enum(PAYMOS_FIAT_CURRENCIES);
const _PaymosCurrencySchema = z.enum(PAYMOS_CURRENCIES);
const _PaymosDepositNetworkSchema = z.enum(PAYMOS_DEPOSIT_NETWORKS);

const _PaymosWithdrawalNetworkSchema = z
  .custom<PaymosWithdrawalNetwork>()
  .superRefine((value, ctx) => {
    if (typeof value !== "string") {
      ctx.addIssue({
        code: "custom",
        message: `Invalid withdrawal network. Supported withdrawal networks (11): ${PAYMOS_WITHDRAWAL_NETWORKS.join(", ")}.`,
      });
      return;
    }
    if (isPaymosDepositOnlyNetwork(value)) {
      ctx.addIssue({
        code: "custom",
        message: `Network '${value}' is deposit-only on Paymos and cannot be used for withdrawals. Supported withdrawal networks (11): ${PAYMOS_WITHDRAWAL_NETWORKS.join(", ")}.`,
      });
      return;
    }
    if (!isPaymosWithdrawalNetwork(value)) {
      ctx.addIssue({
        code: "custom",
        message: `Invalid withdrawal network. Supported withdrawal networks (11): ${PAYMOS_WITHDRAWAL_NETWORKS.join(", ")} (NEAR and SUI are deposit-only).`,
      });
    }
  });

const _PaymosProjectIdSchema = createPrefixedIdSchema("prj", "project_id");
const _PaymosInvoiceIdSchema = createPrefixedIdSchema("inv", "invoice_id");
const _PaymosWithdrawalIdSchema = createPrefixedIdSchema("wdr", "withdrawal_id");
const _PaymosPaymentChannelIdSchema = createPrefixedIdSchema("pc", "payment_channel_id");
const _PaymosPaymentChannelDepositIdSchema = createPrefixedIdSchema(
  "pcd",
  "payment_channel_deposit_id",
);
const _PaymosWebhookEventIdSchema = createPrefixedIdSchema("evt", "event_id");

const _PaymosExternalOrderIdSchema = createUtf8BoundedTextSchema({
  label: "external_order_id",
  maxScalars: 128,
});

const _PaymosWithdrawalExternalOrderIdSchema = createUtf8BoundedTextSchema({
  label: "external_order_id",
  maxScalars: 200,
});

const _PaymosClientIdSchema = createUtf8BoundedTextSchema({
  label: "client_id",
  maxScalars: 200,
});

const _PaymosCancelReasonSchema = createUtf8BoundedTextSchema({
  label: "reason",
  maxScalars: 500,
});

const _PaymosCursorSchema = z.string().superRefine((value, ctx) => {
  if (!isWellFormedUtf8String(value) || CONTROL_CHARS_RE.test(value) || value.trim().length === 0) {
    ctx.addIssue({
      code: "custom",
      message: "cursor must be a non-empty string without control characters.",
    });
  }
});

const _PaymosPaginationLimitSchema = z.number().int().min(1).max(100);
const _PaymosUnixTimestampSchema = z.number().int().min(0).max(MAX_PAYMOS_UNIX_TIMESTAMP);

const _PaymosRfc3339TimestampSchema = z.string().superRefine((value, ctx) => {
  if (!isValidRfc3339Timestamp(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        "Timestamp must be a valid RFC 3339 date-time with timezone (for example '2026-12-09T00:00:00Z').",
    });
  }
});

const _PaymosWalletAddressSchema = z.string().superRefine((value, ctx) => {
  if (value.length === 0 || !PRINTABLE_ASCII_NO_SPACE_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        "Address must be a non-empty printable ASCII string without whitespace or control characters.",
    });
    return;
  }
  if (value.length > 256) {
    ctx.addIssue({
      code: "custom",
      message: "Address must be at most 256 characters.",
    });
  }
});

const _PaymosHttpsUrlSchema = z.string().superRefine((value, ctx) => {
  if (!isWellFormedUtf8String(value) || value.length === 0 || WHITESPACE_OR_CONTROL_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message: "URL must be a non-empty HTTPS URL without whitespace or control characters.",
    });
    return;
  }
  if (value.includes("\\") || value.slice(0, 8).toLowerCase() !== "https://") {
    ctx.addIssue({
      code: "custom",
      message: "URL must start with https:// and contain no backslashes.",
    });
    return;
  }
  const afterScheme = value.slice(8);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.length === 0 || rawAuthority.includes("@")) {
    ctx.addIssue({
      code: "custom",
      message: "HTTPS URL must have a valid host without embedded userinfo.",
    });
    return;
  }
  try {
    const parsed = new URL(value);
    if (
      parsed.protocol !== "https:" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.hostname === ""
    ) {
      ctx.addIssue({ code: "custom", message: "Invalid HTTPS URL." });
    }
  } catch {
    ctx.addIssue({ code: "custom", message: "Invalid HTTPS URL." });
  }
});

const _PaymosInvoiceStatusSchema = z.enum(PAYMOS_INVOICE_STATUSES);
const _PaymosWithdrawalStatusSchema = z.enum(PAYMOS_WITHDRAWAL_STATUSES);
const _PaymosRefundStatusSchema = z.enum(PAYMOS_REFUND_STATUSES);
const _PaymosRefundModeSchema = z.enum(PAYMOS_REFUND_MODES);
const _PaymosSimulateInvoiceStageSchema = z.enum(PAYMOS_SIMULATE_INVOICE_STAGES);
const _PaymosSimulateRefundStatusSchema = z.enum(PAYMOS_SIMULATE_REFUND_STATUSES);
const _PaymosPaymentChannelStatusSchema = z.enum(PAYMOS_PAYMENT_CHANNEL_STATUSES);
const _PaymosPaymentChannelNetworkStatusSchema = z.enum(PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES);
const _PaymosPaymentChannelDepositStatusSchema = z.enum(PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES);
const _PaymosSimulateDepositStageSchema = z.enum(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const _PaymosWebhookEventTypeSchema = z.enum(PAYMOS_WEBHOOK_EVENTS);

export const PaymosAmountSchema: PaymosSchema<string> = asPaymosSchema(_PaymosAmountSchema);
export const PaymosNonNegativeAmountSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosNonNegativeAmountSchema,
);
export const PaymosSignedAmountSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosSignedAmountSchema,
);
export const PaymosStablecoinSchema: PaymosSchema<PaymosStablecoin> = asPaymosSchema(
  _PaymosStablecoinSchema,
);
export const PaymosCryptoAssetSchema: PaymosSchema<PaymosCryptoAsset> = asPaymosSchema(
  _PaymosCryptoAssetSchema,
);
export const PaymosFiatCurrencySchema: PaymosSchema<PaymosFiatCurrency> = asPaymosSchema(
  _PaymosFiatCurrencySchema,
);
export const PaymosCurrencySchema: PaymosSchema<PaymosCurrency> =
  asPaymosSchema(_PaymosCurrencySchema);
export const PaymosDepositNetworkSchema: PaymosSchema<PaymosDepositNetwork> = asPaymosSchema(
  _PaymosDepositNetworkSchema,
);
export const PaymosWithdrawalNetworkSchema: PaymosSchema<PaymosWithdrawalNetwork> = asPaymosSchema(
  _PaymosWithdrawalNetworkSchema,
);

export const PaymosProjectIdSchema: PaymosSchema<string> = asPaymosSchema(_PaymosProjectIdSchema);
export const PaymosInvoiceIdSchema: PaymosSchema<string> = asPaymosSchema(_PaymosInvoiceIdSchema);
export const PaymosWithdrawalIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosWithdrawalIdSchema,
);
export const PaymosPaymentChannelIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosPaymentChannelIdSchema,
);
export const PaymosPaymentChannelDepositIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosPaymentChannelDepositIdSchema,
);
export const PaymosWebhookEventIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosWebhookEventIdSchema,
);

export const PaymosExternalOrderIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosExternalOrderIdSchema,
);
export const PaymosWithdrawalExternalOrderIdSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosWithdrawalExternalOrderIdSchema,
);
export const PaymosClientIdSchema: PaymosSchema<string> = asPaymosSchema(_PaymosClientIdSchema);
export const PaymosCancelReasonSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosCancelReasonSchema,
);
export const PaymosCursorSchema: PaymosSchema<string> = asPaymosSchema(_PaymosCursorSchema);
export const PaymosPaginationLimitSchema: PaymosSchema<number> = asPaymosSchema(
  _PaymosPaginationLimitSchema,
);
export const PaymosUnixTimestampSchema: PaymosSchema<number> = asPaymosSchema(
  _PaymosUnixTimestampSchema,
);
export const PaymosRfc3339TimestampSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosRfc3339TimestampSchema,
);
export const PaymosWalletAddressSchema: PaymosSchema<string> = asPaymosSchema(
  _PaymosWalletAddressSchema,
);
export const PaymosHttpsUrlSchema: PaymosSchema<string> = asPaymosSchema(_PaymosHttpsUrlSchema);

export const PaymosInvoiceStatusSchema: PaymosSchema<PaymosInvoiceStatus> = asPaymosSchema(
  _PaymosInvoiceStatusSchema,
);
export const PaymosWithdrawalStatusSchema: PaymosSchema<PaymosWithdrawalStatus> = asPaymosSchema(
  _PaymosWithdrawalStatusSchema,
);
export const PaymosRefundStatusSchema: PaymosSchema<PaymosRefundStatus> = asPaymosSchema(
  _PaymosRefundStatusSchema,
);
export const PaymosRefundModeSchema: PaymosSchema<PaymosRefundMode> = asPaymosSchema(
  _PaymosRefundModeSchema,
);
export const PaymosSimulateInvoiceStageSchema: PaymosSchema<PaymosSimulateInvoiceStage> =
  asPaymosSchema(_PaymosSimulateInvoiceStageSchema);
export const PaymosSimulateRefundStatusSchema: PaymosSchema<PaymosSimulateRefundStatus> =
  asPaymosSchema(_PaymosSimulateRefundStatusSchema);
export const PaymosPaymentChannelStatusSchema: PaymosSchema<PaymosPaymentChannelStatus> =
  asPaymosSchema(_PaymosPaymentChannelStatusSchema);
export const PaymosPaymentChannelNetworkStatusSchema: PaymosSchema<PaymosPaymentChannelNetworkStatus> =
  asPaymosSchema(_PaymosPaymentChannelNetworkStatusSchema);
export const PaymosPaymentChannelDepositStatusSchema: PaymosSchema<PaymosPaymentChannelDepositStatus> =
  asPaymosSchema(_PaymosPaymentChannelDepositStatusSchema);
export const PaymosSimulateDepositStageSchema: PaymosSchema<PaymosSimulateDepositStage> =
  asPaymosSchema(_PaymosSimulateDepositStageSchema);
export const PaymosWebhookEventTypeSchema: PaymosSchema<PaymosWebhookEventType> = asPaymosSchema(
  _PaymosWebhookEventTypeSchema,
);

// ---------------------------------------------------------------------------
// Invoice Procedure Input Schemas
// ---------------------------------------------------------------------------

const _ProductTitleSchema = createUtf8BoundedTextSchema({
  label: "title",
  maxScalars: 200,
});

const MAX_RAW_PRODUCT_DESCRIPTION_SCALARS = 2_500;
const MAX_TRIMMED_PRODUCT_DESCRIPTION_SCALARS = 2_000;

const _ProductDescriptionSchema = z.string().superRefine((value, ctx) => {
  if (!isWellFormedUtf8String(value) || MULTILINE_CONTROL_CHARS_RE.test(value)) {
    ctx.addIssue({
      code: "custom",
      message: "Product description must be valid UTF-8 without disallowed control characters.",
    });
    return;
  }
  if (countUnicodeScalars(value) > MAX_RAW_PRODUCT_DESCRIPTION_SCALARS) {
    ctx.addIssue({
      code: "custom",
      message: `Product description must be at most ${MAX_RAW_PRODUCT_DESCRIPTION_SCALARS} characters including whitespace.`,
    });
    return;
  }
  if (countUnicodeScalars(value.trim()) > MAX_TRIMMED_PRODUCT_DESCRIPTION_SCALARS) {
    ctx.addIssue({
      code: "custom",
      message: `Product description must be at most ${MAX_TRIMMED_PRODUCT_DESCRIPTION_SCALARS} characters.`,
    });
  }
});

const _InvoiceProductSchema = z.object({
  title: _ProductTitleSchema,
  description: _ProductDescriptionSchema.nullable().optional(),
  quantity: z.number().int().min(1).max(2_147_483_647),
  unit_amount: _PaymosNonNegativeAmountSchema,
});

export const InvoiceProductSchema: PaymosSchema<InvoiceProductInput> =
  asPaymosSchema(_InvoiceProductSchema);

/**
 * Input schema for `invoices.create` (`POST /v1/invoices`).
 * Enforces that `network` is only provided for crypto currencies (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`)
 * and MUST be omitted when pricing in one of the 45 fiat currencies.
 */
export const CreateInvoiceInputSchema: PaymosSchema<CreateInvoiceInput> = asPaymosSchema(
  z
    .object({
      project_id: _PaymosProjectIdSchema,
      amount: _PaymosAmountSchema,
      currency: _PaymosCurrencySchema,
      external_order_id: _PaymosExternalOrderIdSchema,
      network: _PaymosDepositNetworkSchema.nullable().optional(),
      customer_fee_percent: z.number().int().min(0).max(100).nullable().optional(),
      client_id: _PaymosClientIdSchema.nullable().optional(),
      products: z.array(_InvoiceProductSchema).min(1).max(50).nullable().optional(),
    })
    .superRefine((data, ctx) => {
      if (data.network !== undefined && data.network !== null && !isPaymosCryptoAsset(data.currency)) {
        ctx.addIssue({
          code: "custom",
          path: ["network"],
          message: `network is only allowed for crypto currencies (${PAYMOS_CRYPTO_ASSETS.join(", ")}); omit network when pricing an invoice in fiat currency '${data.currency}'.`,
        });
      }
    }),
);

export const GetInvoiceInputSchema: PaymosSchema<GetInvoiceInput> = asPaymosSchema(
  z.object({
    invoice_id: _PaymosInvoiceIdSchema,
  }),
);

export const ListInvoicesInputSchema: PaymosSchema<ListInvoicesInput> = asPaymosSchema(
  z
    .object({
      project_id: _PaymosProjectIdSchema.optional(),
      limit: _PaymosPaginationLimitSchema.optional(),
      cursor: _PaymosCursorSchema.optional(),
      status: z.union([_PaymosInvoiceStatusSchema, z.array(_PaymosInvoiceStatusSchema).min(1)]).optional(),
      external_order_id: _PaymosExternalOrderIdSchema.optional(),
      created_from: _PaymosUnixTimestampSchema.optional(),
      created_to: _PaymosUnixTimestampSchema.optional(),
    })
    .superRefine((query, ctx) => {
      checkUniqueStatusFilter(query.status, ctx);
      if (
        query.created_from !== undefined &&
        query.created_to !== undefined &&
        query.created_from >= query.created_to
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["created_to"],
          message: "created_to must be greater than created_from.",
        });
      }
    })
    .optional(),
);

export const CancelInvoiceInputSchema: PaymosSchema<CancelInvoiceInput> = asPaymosSchema(
  z.object({
    invoice_id: _PaymosInvoiceIdSchema,
    reason: _PaymosCancelReasonSchema,
  }),
);

export const ConfirmInvoicePaymentInputSchema: PaymosSchema<ConfirmInvoicePaymentInput> =
  asPaymosSchema(
    z.object({
      invoice_id: _PaymosInvoiceIdSchema,
      currency: _PaymosCryptoAssetSchema,
      network: _PaymosDepositNetworkSchema,
    }),
  );

export const SimulateInvoicePaymentInputSchema: PaymosSchema<SimulateInvoicePaymentInput> =
  asPaymosSchema(
    z.object({
      invoice_id: _PaymosInvoiceIdSchema,
      stage: _PaymosSimulateInvoiceStageSchema,
    }),
  );

// ---------------------------------------------------------------------------
// Payment Channel & Deposit Procedure Input Schemas
// ---------------------------------------------------------------------------

export const CreatePaymentChannelInputSchema: PaymosSchema<CreatePaymentChannelInput> =
  asPaymosSchema(
    z.object({
      project_id: _PaymosProjectIdSchema,
      external_id: _PaymosExternalOrderIdSchema,
    }),
  );

export const GetPaymentChannelInputSchema: PaymosSchema<GetPaymentChannelInput> = asPaymosSchema(
  z.object({
    payment_channel_id: _PaymosPaymentChannelIdSchema,
  }),
);

export const ListPaymentChannelsInputSchema: PaymosSchema<ListPaymentChannelsInput> =
  asPaymosSchema(
    z
      .object({
        project_id: _PaymosProjectIdSchema.optional(),
        external_id: _PaymosExternalOrderIdSchema.optional(),
        status: z
          .union([
            _PaymosPaymentChannelStatusSchema,
            z.array(_PaymosPaymentChannelStatusSchema).min(1),
          ])
          .optional(),
        limit: _PaymosPaginationLimitSchema.optional(),
        cursor: _PaymosCursorSchema.optional(),
      })
      .superRefine((query, ctx) => {
        checkUniqueStatusFilter(query.status, ctx);
      })
      .optional(),
  );

export const BlockPaymentChannelInputSchema: PaymosSchema<BlockPaymentChannelInput> =
  asPaymosSchema(
    z.object({
      payment_channel_id: _PaymosPaymentChannelIdSchema,
    }),
  );

export const UnblockPaymentChannelInputSchema: PaymosSchema<UnblockPaymentChannelInput> =
  asPaymosSchema(
    z.object({
      payment_channel_id: _PaymosPaymentChannelIdSchema,
    }),
  );

export const SimulatePaymentChannelDepositInputSchema: PaymosSchema<SimulatePaymentChannelDepositInput> =
  asPaymosSchema(
    z.object({
      payment_channel_id: _PaymosPaymentChannelIdSchema,
      amount: _PaymosAmountSchema,
      currency: _PaymosCryptoAssetSchema,
      network: _PaymosDepositNetworkSchema,
      stage: _PaymosSimulateDepositStageSchema.optional(),
    }),
  );

export const GetPaymentChannelDepositInputSchema: PaymosSchema<GetPaymentChannelDepositInput> =
  asPaymosSchema(
    z.object({
      deposit_id: _PaymosPaymentChannelDepositIdSchema,
    }),
  );

export const ReadPaymentChannelDepositsInputSchema: PaymosSchema<ReadPaymentChannelDepositsInput> =
  asPaymosSchema(
    z
      .object({
        project_id: _PaymosProjectIdSchema.optional(),
        payment_channel_id: _PaymosPaymentChannelIdSchema.optional(),
        confirmed_from: _PaymosUnixTimestampSchema.optional(),
        limit: _PaymosPaginationLimitSchema.optional(),
        cursor: _PaymosCursorSchema.optional(),
      })
      .optional(),
  );

// ---------------------------------------------------------------------------
// Refund Procedure Input Schemas (Payment key pk_*, opt-in enableRefunds)
// ---------------------------------------------------------------------------

/**
 * Strict input schema for `refunds.create` (`POST /v1/refunds`).
 * Refund amount and destination are server-calculated from the invoice's first deposit;
 * `.strict()` rejects forbidden client fields (`amount`, `currency`, `network`, `destination_address`, `address`, `parts`).
 */
export const CreateRefundInputSchema: PaymosSchema<CreateRefundInput> = asPaymosSchema(
  z
    .object({
      invoice_id: _PaymosInvoiceIdSchema,
      mode: _PaymosRefundModeSchema,
      external_order_id: _PaymosWithdrawalExternalOrderIdSchema,
    })
    .strict(),
);

export const GetRefundInputSchema: PaymosSchema<GetRefundInput> = asPaymosSchema(
  z.object({
    refund_id: _PaymosWithdrawalIdSchema,
  }),
);

export const ListRefundsInputSchema: PaymosSchema<ListRefundsInput> = asPaymosSchema(
  z
    .object({
      invoice_id: _PaymosInvoiceIdSchema.optional(),
      status: z
        .union([_PaymosRefundStatusSchema, z.array(_PaymosRefundStatusSchema).min(1)])
        .optional(),
      created_from: _PaymosRfc3339TimestampSchema.optional(),
      created_to: _PaymosRfc3339TimestampSchema.optional(),
      cursor: _PaymosCursorSchema.optional(),
      limit: _PaymosPaginationLimitSchema.optional(),
    })
    .superRefine((query, ctx) => {
      checkUniqueStatusFilter(query.status, ctx);
      if (query.created_from !== undefined && query.created_to !== undefined) {
        if (Date.parse(query.created_from) >= Date.parse(query.created_to)) {
          ctx.addIssue({
            code: "custom",
            path: ["created_to"],
            message: "created_to must be later than created_from.",
          });
        }
      }
    })
    .optional(),
);

export const SimulateRefundInputSchema: PaymosSchema<SimulateRefundInput> = asPaymosSchema(
  z
    .object({
      refund_id: _PaymosWithdrawalIdSchema,
      status: _PaymosSimulateRefundStatusSchema,
    })
    .strict(),
);

// ---------------------------------------------------------------------------
// Withdrawal Procedure Input Schemas (Payout key rk_*, opt-in enablePayouts)
// ---------------------------------------------------------------------------

/**
 * Input schema for `withdrawals.create` (`POST /v1/withdrawals`).
 * Strictly enforces the 11 Paymos withdrawal networks and rejects deposit-only `NEAR` and `SUI`.
 */
export const CreateWithdrawalInputSchema: PaymosSchema<CreateWithdrawalInput> = asPaymosSchema(
  z.object({
    destination_address: _PaymosWalletAddressSchema,
    network: _PaymosWithdrawalNetworkSchema,
    currency: _PaymosCryptoAssetSchema,
    amount: _PaymosAmountSchema,
    external_order_id: _PaymosWithdrawalExternalOrderIdSchema,
  }),
);

export const GetWithdrawalInputSchema: PaymosSchema<GetWithdrawalInput> = asPaymosSchema(
  z.object({
    withdrawal_id: _PaymosWithdrawalIdSchema,
  }),
);

export const ListWithdrawalsInputSchema: PaymosSchema<ListWithdrawalsInput> = asPaymosSchema(
  z
    .object({
      limit: _PaymosPaginationLimitSchema.optional(),
      cursor: _PaymosCursorSchema.optional(),
      status: z
        .union([_PaymosWithdrawalStatusSchema, z.array(_PaymosWithdrawalStatusSchema).min(1)])
        .optional(),
      external_order_id: _PaymosWithdrawalExternalOrderIdSchema.optional(),
      created_from: _PaymosUnixTimestampSchema.optional(),
      created_to: _PaymosUnixTimestampSchema.optional(),
    })
    .superRefine((query, ctx) => {
      checkUniqueStatusFilter(query.status, ctx);
      if (
        query.created_from !== undefined &&
        query.created_to !== undefined &&
        query.created_from >= query.created_to
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["created_to"],
          message: "created_to must be greater than created_from.",
        });
      }
    })
    .optional(),
);

export const CancelWithdrawalInputSchema: PaymosSchema<CancelWithdrawalInput> = asPaymosSchema(
  z.object({
    withdrawal_id: _PaymosWithdrawalIdSchema,
    reason: _PaymosCancelReasonSchema,
  }),
);

export const SimulateWithdrawalCompletionInputSchema: PaymosSchema<SimulateWithdrawalCompletionInput> =
  asPaymosSchema(
    z.object({
      withdrawal_id: _PaymosWithdrawalIdSchema,
    }),
  );

// ---------------------------------------------------------------------------
// Webhook Envelope Schema
// ---------------------------------------------------------------------------

export const PaymosWebhookEnvelopeSchema: PaymosSchema<PaymosWebhookEnvelopeInput> = asPaymosSchema(
  z.object({
    event_id: _PaymosWebhookEventIdSchema,
    event_type: z.string().min(1),
    version: z.number().int().min(1),
    occurred_at: _PaymosUnixTimestampSchema,
    data: z.record(z.string(), z.unknown()),
  }),
);
