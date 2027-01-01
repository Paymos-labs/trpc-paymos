# @paymos/trpc

Official **[tRPC v11](https://trpc.io)** integration for **[Paymos](https://paymos.io)** — drop-in typed tRPC router factory, strict Zod v3/v4 schemas, canonical HMAC-SHA256 Merchant API client, and Web Fetch webhook handler (`crypto.timingSafeEqual` + RFC 9457 `application/problem+json`).

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with **45 fiat pricing currencies** and unified double-entry merchant balances per asset.

- Website: [paymos.io](https://paymos.io)
- Server SDKs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhook Verification: [paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Sandbox Testing: [paymos.io/docs/testing](https://paymos.io/docs/testing)
- Pricing: `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants), zero Paymos withdrawal commission with subsidised network fees

## Security-First Design

- **Mandatory auth-first procedure wrapping:** `procedure` is **required** and must be a middleware-wrapped procedure (such as your app's `protectedProcedure`, plus optional stricter `refundProcedure` / `payoutProcedure`). Omitting `procedure` or passing raw unauthenticated `t.procedure` fails closed at construction with `PaymosConfigurationError`.
- **Dangerous routes strictly opt-in:** `refunds.*`, `withdrawals.*`, `balances.get`, and all `simulate*` mutations are **excluded by default** at both runtime and the TypeScript type level unless explicitly enabled via `enableRefunds: true`, `enablePayouts: true`, or `enableSandbox: true`.
- **Payment vs. Payout key boundary:** Enabling `enablePayouts: true` requires a separate `payoutClient` or dedicated `payoutApiKey` / `payoutApiSecret` (`rk_test_*` / `rk_live_*` + `sk_test_*` / `sk_live_*`). Sandbox routes fail closed if live keys (`pk_live_*` / `rk_live_*`) are configured.
- **Zero secret or upstream body leakage:** `mapPaymosErrorToTRPCError()` maps every `PaymosApiError` HTTP status (`400 -> BAD_REQUEST`, `401 -> UNAUTHORIZED`, `403 -> FORBIDDEN`, `404/410 -> NOT_FOUND`, `409 -> CONFLICT`, `429 -> TOO_MANY_REQUESTS`, `503 -> SERVICE_UNAVAILABLE`, `5xx -> INTERNAL_SERVER_ERROR`) to static client-safe messages without forwarding raw upstream bodies, stack traces, or credentials.
- **Hardened `PaymosClient`:** Canonical `HMAC-SHA256` signing (`Authorization: HMAC-SHA256 {api_key}:{sig}` + `X-Request-Timestamp`), single canonical origin `https://api.paymos.io` (HTTPS required for live keys even on loopback; loopback HTTP allowed only for test keys), `redirect: "manual"` with 3xx / opaque-redirect refusal, streaming `maxResponseBytes` cap (10 MiB default), per-attempt `AbortController` total deadline, and safe-method (`GET`/`HEAD`/`OPTIONS`) retry only.
- **RFC 9457 Web Fetch Webhook Handler:** Constant-time `crypto.timingSafeEqual` verification of `X-Webhook-Signature` (`t=...,v1=...`), dual-`v1=` rotation, 300s replay tolerance, 1 MiB streaming body cap (`413`), race-safe & retry-safe `event_id` deduplication (concurrent in-flight deliveries return retryable `503 Service Unavailable` with `Retry-After: 5`; only completed events return `200` duplicate), and zero `err.message` leakage on `500` errors. Zero runtime dependency on `@trpc/server` or `zod`.

## Installation

```bash
npm install @paymos/trpc @trpc/server zod
```

Requires `@trpc/server@^11.0.0`, `zod@^3.24.0 || ^4.0.0`, and Node.js `>=20.0.0`.

## Quick Start

### 1. Mount `createPaymosRouter` on your tRPC v11 App Router

```ts
import { TRPCError, initTRPC } from "@trpc/server";
import { createPaymosRouter } from "@paymos/trpc";

interface Context {
  userId: string | null;
  role: "anonymous" | "merchant" | "finance";
}

const t = initTRPC.context<Context>().create();

const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.userId) {
    throw new TRPCError({ code: "UNAUTHORIZED" });
  }
  return next({ ctx: { ...ctx, userId: ctx.userId } });
});

const merchantProcedure = protectedProcedure.use(({ ctx, next }) => {
  if (ctx.role !== "merchant" && ctx.role !== "finance") {
    throw new TRPCError({ code: "FORBIDDEN" });
  }
  return next();
});

const financeProcedure = protectedProcedure.use(({ ctx, next }) => {
  if (ctx.role !== "finance") {
    throw new TRPCError({ code: "FORBIDDEN" });
  }
  return next();
});

export const appRouter = t.router({
  paymos: createPaymosRouter(t, {
    // Required: middleware-wrapped procedure (raw t.procedure is rejected with PaymosConfigurationError)
    procedure: merchantProcedure,
    refundProcedure: financeProcedure,
    payoutProcedure: financeProcedure,
    apiKey: process.env.PAYMOS_API_KEY!, // pk_live_* or pk_test_*
    apiSecret: process.env.PAYMOS_API_SECRET!, // sk_live_* or sk_test_*
    // Opt-in refunds (signed with Payment key pk_*, restricted via refundProcedure)
    enableRefunds: true,
    // Opt-in payouts & balances (requires separate Payout key rk_* + sk_*)
    enablePayouts: true,
    payoutApiKey: process.env.PAYMOS_PAYOUT_API_KEY!,
    payoutApiSecret: process.env.PAYMOS_PAYOUT_API_SECRET!,
    // Optional server-side error logging (client only receives safe static TRPCError)
    onError: (err, { procedure }) => {
      console.error("Paymos procedure failed:", procedure, err);
    },
  }),
});

export type AppRouter = typeof appRouter;
```

### 2. Call End-to-End Typed Procedures with `@trpc/client`

```ts
import { createTRPCClient, httpBatchLink } from "@trpc/client";
import type { AppRouter } from "./server";

const trpc = createTRPCClient<AppRouter>({
  links: [httpBatchLink({ url: "https://your-app.example.com/api/trpc" })],
});

// Create a fiat-priced invoice (network is omitted so the payer picks asset + network at checkout)
const invoice = await trpc.paymos.invoices.create.mutate({
  project_id: "prj_1",
  amount: "49.00",
  currency: "USD",
  external_order_id: "order-2026-001",
});

// Create a crypto-priced invoice locked to a deposit network (all 13 deposit networks supported)
const xautInvoice = await trpc.paymos.invoices.create.mutate({
  project_id: "prj_1",
  amount: "0.25",
  currency: "XAUT",
  network: "ERC20",
  external_order_id: "order-xaut-001",
});

// Provision an idempotent Payment Channel for a returning customer
const channel = await trpc.paymos.paymentChannels.create.mutate({
  project_id: "prj_1",
  external_id: "customer-42",
});

// Fetch unified merchant balances (only present when enablePayouts: true)
const balances = await trpc.paymos.balances.get.query();
```

### 3. Handle Paymos Webhooks Alongside tRPC's Fetch Adapter

Works cleanly in Next.js App Router (`app/api/webhooks/paymos/route.ts`), Hono, Cloudflare Workers (with `nodejs_compat`), Bun, and Node.js:

```ts
import { createPaymosWebhookHandler } from "@paymos/trpc/webhooks";

export const POST = createPaymosWebhookHandler({
  secret: process.env.PAYMOS_WEBHOOK_SECRET!, // whsec_*
  toleranceSeconds: 300, // default replay window (0..86400s)
  maxBodyBytes: 1024 * 1024, // 1 MiB default
  onEvent: async (event) => {
    // Deduplication is keyed on signed event.event_id (never unsigned X-Webhook-Id).
    // If onEvent throws, the in-flight lock is released and RFC 9457 HTTP 500 is returned
    // so Paymos retries safely without leaking internal error details.
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Fulfill order
        break;
      case "payment_channel.deposit.confirmed":
        // Credit customer only on confirmed + is_final
        break;
      case "withdrawal.completed":
        // Mark payout or refund completed
        break;
    }
  },
});
```

### 4. Reuse Exported Zod Schemas on the Client

Import validation schemas without pulling in server router or crypto code:

```ts
import {
  CreateInvoiceInputSchema,
  CreateWithdrawalInputSchema,
  CreateRefundInputSchema,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_WITHDRAWAL_NETWORKS,
} from "@paymos/trpc/schemas";
```

## Mounted Procedures

| Namespace | Procedure | Type | Opt-in Flag | Credential | Paymos Endpoint |
| --- | --- | --- | --- | --- | --- |
| `invoices` | `create` | mutation | — | Payment (`pk_*`) | `POST /v1/invoices` |
| `invoices` | `get` | query | — | Payment (`pk_*`) | `GET /v1/invoices/{id}` |
| `invoices` | `list` | query | — | Payment (`pk_*`) | `GET /v1/invoices` |
| `invoices` | `cancel` | mutation | — | Payment (`pk_*`) | `POST /v1/invoices/{id}/cancel` |
| `invoices` | `confirmPayment` | mutation | — | Payment (`pk_*`) | `POST /v1/invoices/{id}/confirm-payment` |
| `invoices` | `simulatePayment` | mutation | `enableSandbox` | Payment (`pk_test_*`) | `POST /v1/sandbox/invoices/{id}/simulate-payment` |
| `paymentChannels` | `create` | mutation | — | Payment (`pk_*`) | `POST /v1/payment-channels` |
| `paymentChannels` | `get` | query | — | Payment (`pk_*`) | `GET /v1/payment-channels/{id}` |
| `paymentChannels` | `list` | query | — | Payment (`pk_*`) | `GET /v1/payment-channels` |
| `paymentChannels` | `block` | mutation | — | Payment (`pk_*`) | `POST /v1/payment-channels/{id}/block` |
| `paymentChannels` | `unblock` | mutation | — | Payment (`pk_*`) | `POST /v1/payment-channels/{id}/unblock` |
| `paymentChannels` | `simulateDeposit` | mutation | `enableSandbox` | Payment (`pk_test_*`) | `POST /v1/sandbox/payment-channels/{id}/simulate-deposit` |
| `paymentChannelDeposits` | `get` | query | — | Payment (`pk_*`) | `GET /v1/payment-channel-deposits/{id}` |
| `paymentChannelDeposits` | `read` | query | — | Payment (`pk_*`) | `GET /v1/payment-channel-deposits` |
| `system` | `time` | query | — | Unauthenticated | `GET /v1/time` |
| `refunds` | `create` | mutation | `enableRefunds` | Payment (`pk_*`) | `POST /v1/refunds` |
| `refunds` | `get` | query | `enableRefunds` | Payment (`pk_*`) | `GET /v1/refunds/{id}` |
| `refunds` | `list` | query | `enableRefunds` | Payment (`pk_*`) | `GET /v1/refunds` |
| `refunds` | `simulate` | mutation | `enableRefunds` + `enableSandbox` | Payment (`pk_test_*`) | `POST /v1/sandbox/refunds/{id}/simulate` |
| `withdrawals` | `create` | mutation | `enablePayouts` | Payout (`rk_*`) | `POST /v1/withdrawals` |
| `withdrawals` | `get` | query | `enablePayouts` | Payout (`rk_*`) | `GET /v1/withdrawals/{id}` |
| `withdrawals` | `list` | query | `enablePayouts` | Payout (`rk_*`) | `GET /v1/withdrawals` |
| `withdrawals` | `cancel` | mutation | `enablePayouts` | Payout (`rk_*`) | `POST /v1/withdrawals/{id}/cancel` |
| `withdrawals` | `simulateCompletion` | mutation | `enablePayouts` + `enableSandbox` | Payout (`rk_test_*`) | `POST /v1/sandbox/withdrawals/{id}/simulate-completion` |
| `balances` | `get` | query | `enablePayouts` | Payout (`rk_*`) | `GET /v1/balances` |

## Canonical Network Codes

- **13 Deposit Networks:** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX` (Avalanche C-Chain), `SOL` (Solana), `NEAR`, `SUI`, `PLASMA`.
- **11 Withdrawal Networks:** Same set excluding `NEAR` and `SUI`, which are deposit-only and rejected by `PaymosWithdrawalNetworkSchema` with a diagnostic error.

## License

MIT — Copyright (c) 2026 Paymos Labs
