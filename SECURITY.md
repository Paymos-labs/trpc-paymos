# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `@paymos/trpc`, please email **support@paymos.io** with a detailed description and reproduction steps. Do not open a public GitHub issue for security disclosures.

## Security Best Practices

1. **Always wrap `createPaymosRouter` with authenticated procedures:** Pass an authenticated `procedure` (such as `protectedProcedure`) and consider dedicated role-gated `refundProcedure` and `payoutProcedure` builders for refund and withdrawal routes.
2. **Keep Payment (`pk_*`) and Payout (`rk_*`) credentials separate:** Never supply Payout keys to services that only create invoices or verify webhooks. `createPaymosRouter` enforces dedicated Payout credentials when `enablePayouts: true`.
3. **Never enable `enableSandbox: true` in Production:** `createPaymosRouter` fails closed if `enableSandbox: true` is paired with live keys (`pk_live_*` / `rk_live_*`).
4. **Verify webhook signatures over exact raw request bytes:** Use `createPaymosWebhookHandler` or `verifyPaymosWebhook` before decoding JSON, keep replay tolerance bounded (default `300s`), and deduplicate deliveries strictly on the signed `event.event_id` field (never the unsigned `X-Webhook-Id` header).
5. **Use a shared `PaymosWebhookDedupeStore` across horizontally scaled instances:** The built-in `InMemoryWebhookDedupeStore` protects single-process deployments against concurrent delivery races; multi-instance deployments should supply a Redis- or database-backed `PaymosWebhookDedupeStore`.
