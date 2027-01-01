import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { createTRPCClient, httpBatchLink } from "@trpc/client";
import { TRPCError, initTRPC } from "@trpc/server";
import { createHTTPServer } from "@trpc/server/adapters/standalone";
import { afterEach, describe, expect, it } from "vitest";
import {
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  createPaymosRouter,
  mapPaymosErrorToTRPCError,
} from "../src/index.js";

interface AppContext {
  readonly userId: string | null;
  readonly role: "anonymous" | "merchant" | "finance";
}

const cleanupFns: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanupFns.length > 0) {
    await cleanupFns.pop()!();
  }
});

interface MockHit {
  readonly method: string;
  readonly url: string;
  readonly auth: string | undefined;
  readonly timestamp: string | undefined;
  readonly body: unknown;
}

async function startMockPaymosServer(
  customHandler?: (req: IncomingMessage, res: ServerResponse, rawBody: string) => boolean,
): Promise<{ url: string; hits: MockHit[] }> {
  const hits: MockHit[] = [];

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      let parsedBody: unknown = undefined;
      if (rawBody.length > 0) {
        try {
          parsedBody = JSON.parse(rawBody);
        } catch {
          parsedBody = rawBody;
        }
      }
      hits.push({
        method: req.method ?? "",
        url: req.url ?? "",
        auth: req.headers.authorization,
        timestamp: req.headers["x-request-timestamp"] as string | undefined,
        body: parsedBody,
      });

      if (customHandler && customHandler(req, res, rawBody)) {
        return;
      }

      res.setHeader("content-type", "application/json");
      const url = req.url ?? "";

      if (req.method === "GET" && url === "/v1/time") {
        res.end(JSON.stringify({ server_time: 1700000000 }));
        return;
      }
      if (req.method === "POST" && url === "/v1/invoices") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "ord-1", amount: "49.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/invoices/inv_created_1") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "paid",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "ord-1", amount: "49.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000010,
          }),
        );
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/invoices")) {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.method === "POST" && url === "/v1/invoices/inv_created_1/cancel") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "ord-1", amount: "49.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000020,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/invoices/inv_created_1/confirm-payment") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "awaiting_payment",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "ord-1", amount: "49.00", currency: "USD" },
            payment: { currency: "USDT", network: "TRC20", expected: "49.00" },
            created_at: 1700000000,
            updated_at: 1700000030,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/sandbox/invoices/inv_created_1/simulate-payment") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "paid",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "ord-1", amount: "49.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000040,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/payment-channels") {
        res.end(
          JSON.stringify({
            id: "pc_1",
            project_id: "prj_1",
            external_id: "cust-1",
            status: "active",
            is_accepting_payments: true,
            is_fully_provisioned: true,
            is_test: true,
            applied_fee_percent: 1,
            customer_fee_percent: 0,
            networks: [],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/payment-channels/pc_1") {
        res.end(
          JSON.stringify({
            id: "pc_1",
            project_id: "prj_1",
            external_id: "cust-1",
            status: "active",
            is_accepting_payments: true,
            is_fully_provisioned: true,
            is_test: true,
            applied_fee_percent: 1,
            customer_fee_percent: 0,
            networks: [],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/payment-channels")) {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (
        req.method === "POST" &&
        (url === "/v1/payment-channels/pc_1/block" || url === "/v1/payment-channels/pc_1/unblock")
      ) {
        res.end(
          JSON.stringify({
            id: "pc_1",
            project_id: "prj_1",
            external_id: "cust-1",
            status: url.endsWith("/block") ? "blocked" : "active",
            is_accepting_payments: !url.endsWith("/block"),
            is_fully_provisioned: true,
            is_test: true,
            applied_fee_percent: 1,
            customer_fee_percent: 0,
            networks: [],
            created_at: 1700000000,
            updated_at: 1700000050,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/sandbox/payment-channels/pc_1/simulate-deposit") {
        res.end(
          JSON.stringify({
            id: "pcd_1",
            payment_channel_id: "pc_1",
            project_id: "prj_1",
            payment_channel_external_id: "cust-1",
            status: "confirmed",
            is_final: true,
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            gross: "10.00",
            fee: "0.10",
            net: "9.90",
            tx_hash: "0xabc",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/payment-channel-deposits/pcd_1") {
        res.end(
          JSON.stringify({
            id: "pcd_1",
            payment_channel_id: "pc_1",
            project_id: "prj_1",
            payment_channel_external_id: "cust-1",
            status: "confirmed",
            is_final: true,
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            gross: "10.00",
            fee: "0.10",
            net: "9.90",
            tx_hash: "0xabc",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/payment-channel-deposits")) {
        res.end(JSON.stringify({ items: [], next_cursor: "cur_1" }));
        return;
      }
      if (req.method === "POST" && url === "/v1/refunds") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            type: "refund",
            mode: "overpayment",
            external_order_id: "ref-1",
            status: "created",
            is_final: false,
            is_test: true,
            amount: "2.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/refunds/wdr_ref_1") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            type: "refund",
            mode: "overpayment",
            external_order_id: "ref-1",
            status: "completed",
            is_final: true,
            is_test: true,
            amount: "2.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/refunds")) {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.method === "POST" && url === "/v1/sandbox/refunds/wdr_ref_1/simulate") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            type: "refund",
            mode: "overpayment",
            external_order_id: "ref-1",
            status: "completed",
            is_final: true,
            is_test: true,
            amount: "2.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/withdrawals") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout-1",
            status: "created",
            is_final: false,
            is_test: true,
            amount: "25.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/withdrawals/wdr_1") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout-1",
            status: "completed",
            is_final: true,
            is_test: true,
            amount: "25.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/withdrawals")) {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.method === "POST" && url === "/v1/withdrawals/wdr_1/cancel") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout-1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            amount: "25.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "POST" && url === "/v1/sandbox/withdrawals/wdr_1/simulate-completion") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout-1",
            status: "completed",
            is_final: true,
            is_test: true,
            amount: "25.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && url === "/v1/balances") {
        res.end(JSON.stringify([{ currency: "USDT", available: "125.50" }]));
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ title: "Not Found", status: 404, detail: "Unknown route" }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanupFns.push(
    () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  const addr = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${addr.port}`, hits };
}

describe("createPaymosRouter() with real @trpc/server v11 & @trpc/client", () => {
  it("keeps refunds, payouts, and sandbox procedures strictly opt-in by default and enforces fail-closed guards", async () => {
    const mock = await startMockPaymosServer();
    const t = initTRPC.context<AppContext>().create();
    const guardedProcedure = t.procedure.use(({ next }) => next());

    // Omitting procedure or passing raw t.procedure (including refundProcedure/payoutProcedure) MUST fail closed
    expect(() =>
      createPaymosRouter(t, {
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url, retry: false },
      } as unknown as Parameters<typeof createPaymosRouter>[1]),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosRouter(t, {
        procedure: t.procedure,
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url, retry: false },
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        refundProcedure: t.procedure,
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url, retry: false },
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        payoutProcedure: t.procedure,
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url, retry: false },
      }),
    ).toThrow(PaymosConfigurationError);

    const defaultRouter = createPaymosRouter(t, {
      procedure: guardedProcedure,
      apiKey: "pk_test_default",
      apiSecret: "sk_test_default",
      clientOptions: { baseUrl: mock.url, retry: false },
    });

    const record = defaultRouter._def.record as Record<string, unknown>;
    expect(record.invoices).toBeDefined();
    expect(record.paymentChannels).toBeDefined();
    expect(record.paymentChannelDeposits).toBeDefined();
    expect(record.system).toBeDefined();
    expect(record.refunds).toBeUndefined();
    expect(record.withdrawals).toBeUndefined();
    expect(record.balances).toBeUndefined();

    expect("simulatePayment" in defaultRouter.invoices).toBe(false);
    expect("simulateDeposit" in defaultRouter.paymentChannels).toBe(false);

    const procedurePaths = Object.keys(defaultRouter._def.procedures);
    expect(procedurePaths).toContain("invoices.create");
    expect(procedurePaths).toContain("paymentChannels.create");
    expect(procedurePaths).toContain("paymentChannelDeposits.read");
    expect(procedurePaths).toContain("system.time");
    expect(procedurePaths).not.toContain("invoices.simulatePayment");
    expect(procedurePaths).not.toContain("paymentChannels.simulateDeposit");
    expect(procedurePaths).not.toContain("refunds.create");
    expect(procedurePaths).not.toContain("withdrawals.create");
    expect(procedurePaths).not.toContain("balances.get");

    // enablePayouts without separate payoutClient or payoutApiKey/payoutApiSecret MUST throw
    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url },
        enablePayouts: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // Passing the same client instance as both client and payoutClient MUST throw
    const dualClient = new PaymosClient({
      apiKey: "pk_test_dual",
      apiSecret: "sk_test_dual",
      payoutApiKey: "rk_test_dual",
      payoutApiSecret: "sk_test_dual_rk",
      baseUrl: mock.url,
    });
    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        client: dualClient,
        payoutClient: dualClient,
        enablePayouts: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // enableSandbox with live keys MUST fail closed
    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        apiKey: "pk_live_prod",
        apiSecret: "sk_live_prod",
        enableSandbox: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // Forged non-PaymosClient objects MUST be rejected (HIGH-4)
    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        client: { hasPaymentCredentials: true, keyEnvironment: "test" } as unknown as PaymosClient,
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        apiKey: "pk_test_default",
        apiSecret: "sk_test_default",
        clientOptions: { baseUrl: mock.url },
        payoutClient: { hasPayoutCredentials: true, keyEnvironment: "test" } as unknown as PaymosClient,
        enablePayouts: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // Mixed test paymentClient + live payoutClient MUST be rejected (HIGH-4)
    const testPaymentClient = new PaymosClient({
      apiKey: "pk_test_mix",
      apiSecret: "sk_test_mix",
      baseUrl: mock.url,
    });
    const livePayoutClient = new PaymosClient({
      payoutApiKey: "rk_live_mix",
      payoutApiSecret: "sk_live_mix",
      baseUrl: "https://api.paymos.io",
    });
    expect(() =>
      createPaymosRouter(t, {
        procedure: guardedProcedure,
        client: testPaymentClient,
        payoutClient: livePayoutClient,
        enablePayouts: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // clientOptions credential smuggling MUST be ignored (HIGH-4)
    const smuggledRouter = createPaymosRouter(t, {
      procedure: guardedProcedure,
      apiKey: "pk_test_legit",
      apiSecret: "sk_test_legit",
      clientOptions: {
        baseUrl: mock.url,
        retry: false,
        apiKey: "pk_live_smuggled",
        apiSecret: "sk_live_smuggled",
        payoutApiKey: "rk_live_smuggled",
        payoutApiSecret: "sk_live_smuggled",
      } as unknown as { baseUrl: string; retry: false },
    });
    const smuggledCaller = t.createCallerFactory(smuggledRouter)({
      userId: "u1",
      role: "merchant",
    });
    await smuggledCaller.invoices.get({ invoice_id: "inv_created_1" });
    expect(mock.hits.at(-1)?.auth).toMatch(/^HMAC-SHA256 pk_test_legit:/);
  });

  it("wraps every procedure with caller auth middleware and executes full payment/refund/payout/sandbox lifecycle via createCallerFactory", async () => {
    const mock = await startMockPaymosServer();
    const t = initTRPC.context<AppContext>().create();

    const protectedProcedure = t.procedure.use(({ ctx, next }) => {
      if (!ctx.userId) {
        throw new TRPCError({ code: "UNAUTHORIZED", message: "Sign in required" });
      }
      return next({ ctx: { ...ctx, userId: ctx.userId } });
    });

    const financeProcedure = protectedProcedure.use(({ ctx, next }) => {
      if (ctx.role !== "finance") {
        throw new TRPCError({ code: "FORBIDDEN", message: "Finance role required" });
      }
      return next();
    });

    const paymosRouter = createPaymosRouter(t, {
      apiKey: "pk_test_payment",
      apiSecret: "sk_test_payment_secret",
      payoutApiKey: "rk_test_payout",
      payoutApiSecret: "sk_test_payout_secret",
      clientOptions: { baseUrl: mock.url, retry: false },
      procedure: protectedProcedure,
      payoutProcedure: financeProcedure,
      enableRefunds: true,
      enablePayouts: true,
      enableSandbox: true,
    });

    const appRouter = t.router({ paymos: paymosRouter });
    const createCaller = t.createCallerFactory(appRouter);

    // 1. Anonymous caller is blocked BEFORE any upstream Paymos HTTP request fires
    const anonCaller = createCaller({ userId: null, role: "anonymous" });
    await expect(anonCaller.paymos.system.time()).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      message: "Sign in required",
    });
    expect(mock.hits).toHaveLength(0);

    // 2. Authenticated merchant caller can invoke payment + refund procedures, but NOT finance payouts
    const merchantCaller = createCaller({ userId: "usr_1", role: "merchant" });
    await expect(merchantCaller.paymos.balances.get()).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: "Finance role required",
    });
    expect(mock.hits).toHaveLength(0);

    const timeRes = await merchantCaller.paymos.system.time();
    expect(timeRes.server_time).toBe(1700000000);

    const createdInvoice = await merchantCaller.paymos.invoices.create({
      project_id: "prj_1",
      amount: "49.00",
      currency: "USD",
      external_order_id: "ord-1",
    });
    expect(createdInvoice.invoice_id).toBe("inv_created_1");
    expect(mock.hits.at(-1)?.auth).toMatch(/^HMAC-SHA256 pk_test_payment:/);

    expect((await merchantCaller.paymos.invoices.get({ invoice_id: "inv_created_1" })).status).toBe("paid");
    expect((await merchantCaller.paymos.invoices.list({ limit: 10 })).items).toEqual([]);
    expect(
      (
        await merchantCaller.paymos.invoices.confirmPayment({
          invoice_id: "inv_created_1",
          currency: "USDT",
          network: "TRC20",
        })
      ).status,
    ).toBe("awaiting_payment");
    expect(
      (
        await merchantCaller.paymos.invoices.simulatePayment({
          invoice_id: "inv_created_1",
          stage: "paid",
        })
      ).status,
    ).toBe("paid");
    expect(
      (
        await merchantCaller.paymos.invoices.cancel({
          invoice_id: "inv_created_1",
          reason: "Order cancelled",
        })
      ).status,
    ).toBe("cancelled");

    // Payment channels & deposits
    expect(
      (await merchantCaller.paymos.paymentChannels.create({ project_id: "prj_1", external_id: "cust-1" }))
        .id,
    ).toBe("pc_1");
    expect((await merchantCaller.paymos.paymentChannels.get({ payment_channel_id: "pc_1" })).status).toBe(
      "active",
    );
    expect((await merchantCaller.paymos.paymentChannels.list()).items).toEqual([]);
    expect((await merchantCaller.paymos.paymentChannels.block({ payment_channel_id: "pc_1" })).status).toBe(
      "blocked",
    );
    expect(
      (await merchantCaller.paymos.paymentChannels.unblock({ payment_channel_id: "pc_1" })).status,
    ).toBe("active");
    expect(
      (
        await merchantCaller.paymos.paymentChannels.simulateDeposit({
          payment_channel_id: "pc_1",
          amount: "10.00",
          currency: "USDT",
          network: "TRC20",
          stage: "confirmed",
        })
      ).id,
    ).toBe("pcd_1");
    expect((await merchantCaller.paymos.paymentChannelDeposits.get({ deposit_id: "pcd_1" })).net).toBe(
      "9.90",
    );
    expect((await merchantCaller.paymos.paymentChannelDeposits.read({ limit: 5 })).next_cursor).toBe(
      "cur_1",
    );

    // Refunds (signed with pk_test_payment)
    const refund = await merchantCaller.paymos.refunds.create({
      invoice_id: "inv_created_1",
      mode: "overpayment",
      external_order_id: "ref-1",
    });
    expect(refund.withdrawal_id).toBe("wdr_ref_1");
    expect(mock.hits.at(-1)?.auth).toMatch(/^HMAC-SHA256 pk_test_payment:/);
    expect((await merchantCaller.paymos.refunds.get({ refund_id: "wdr_ref_1" })).status).toBe("completed");
    expect((await merchantCaller.paymos.refunds.list()).items).toEqual([]);
    expect(
      (
        await merchantCaller.paymos.refunds.simulate({
          refund_id: "wdr_ref_1",
          status: "completed",
        })
      ).status,
    ).toBe("completed");

    // 3. Finance caller executes payout & balance calls exclusively signed with rk_test_payout
    const financeCaller = createCaller({ userId: "usr_fin", role: "finance" });
    const balances = await financeCaller.paymos.balances.get();
    expect(balances).toEqual([{ currency: "USDT", available: "125.50" }]);
    expect(mock.hits.at(-1)?.auth).toMatch(/^HMAC-SHA256 rk_test_payout:/);

    const withdrawal = await financeCaller.paymos.withdrawals.create({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "25.00",
      external_order_id: "payout-1",
    });
    expect(withdrawal.withdrawal_id).toBe("wdr_1");
    expect(mock.hits.at(-1)?.auth).toMatch(/^HMAC-SHA256 rk_test_payout:/);
    expect((await financeCaller.paymos.withdrawals.get({ withdrawal_id: "wdr_1" })).status).toBe(
      "completed",
    );
    expect((await financeCaller.paymos.withdrawals.list()).items).toEqual([]);
    expect(
      (
        await financeCaller.paymos.withdrawals.simulateCompletion({
          withdrawal_id: "wdr_1",
        })
      ).status,
    ).toBe("completed");
    expect(
      (
        await financeCaller.paymos.withdrawals.cancel({
          withdrawal_id: "wdr_1",
          reason: "Manual cancel",
        })
      ).status,
    ).toBe("cancelled");

    // 4. Zod validation rejects deposit-only NEAR withdrawal and fiat invoice with network BEFORE calling Paymos
    const hitsBeforeValidation = mock.hits.length;
    await expect(
      financeCaller.paymos.withdrawals.create({
        destination_address: "alice.near",
        network: "NEAR" as unknown as "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "payout-near-invalid",
      }),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    await expect(
      merchantCaller.paymos.invoices.create({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        network: "TRC20",
        external_order_id: "ord-fiat-net-invalid",
      }),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    expect(mock.hits.length).toBe(hitsBeforeValidation);

    // 5. Emoji external_order_id (100 Unicode scalars = 200 UTF-16 code units) passes BOTH Zod & PaymosClient (MEDIUM-2)
    const emojiInv = await merchantCaller.paymos.invoices.create({
      project_id: "prj_1",
      amount: "49.00",
      currency: "USD",
      external_order_id: "🚀".repeat(100),
    });
    expect(emojiInv.invoice_id).toBe("inv_created_1");

    // 6. Compile-time negative type check (CRITICAL-1): procedure input types never collapse to any
    if (false as boolean) {
      // @ts-expect-error - bogus input object must fail TypeScript compilation
      await merchantCaller.paymos.invoices.create({ totallyBogus: true });
      await financeCaller.paymos.withdrawals.create({
        destination_address: "alice.near",
        // @ts-expect-error - deposit-only NEAR must fail TypeScript compilation on withdrawals.create
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "payout-near",
      });
    }
  });

  it("maps every PaymosApiError HTTP status to the exact TRPCError code with ZERO secret/upstream body leakage", async () => {
    const cases: Array<[number, string]> = [
      [400, "BAD_REQUEST"],
      [401, "UNAUTHORIZED"],
      [403, "FORBIDDEN"],
      [404, "NOT_FOUND"],
      [409, "CONFLICT"],
      [410, "NOT_FOUND"],
      [429, "TOO_MANY_REQUESTS"],
      [503, "SERVICE_UNAVAILABLE"],
      [500, "INTERNAL_SERVER_ERROR"],
      [502, "INTERNAL_SERVER_ERROR"],
    ];

    const secretMarker = "INTERNAL_DB_ROW_SECRET_XYZ_42";

    for (const [status, expectedCode] of cases) {
      const apiErr = new PaymosApiError(
        status,
        `Upstream failed with ${secretMarker}`,
        {
          type: "about:blank",
          title: "Upstream Error",
          status,
          detail: `Raw detail ${secretMarker}`,
          code: "upstream_internal_code",
        },
        new Headers(),
        `{"detail":"${secretMarker}"}`,
      );
      const mapped = mapPaymosErrorToTRPCError(apiErr);
      expect(mapped.code).toBe(expectedCode);
      expect(mapped.message).not.toContain(secretMarker);
      expect(mapped.message).not.toContain("upstream_internal_code");
      expect(mapped.cause).toBeUndefined();
    }

    // Verify over a real tRPC HTTP standalone server + @trpc/client httpBatchLink!
    const observedErrors: Array<{ procedure: string; status?: number | undefined }> = [];
    const mock = await startMockPaymosServer((req, res) => {
      if (req.url === "/v1/invoices/inv_conflict") {
        res.statusCode = 409;
        res.setHeader("content-type", "application/problem+json");
        res.end(
          JSON.stringify({
            type: "about:blank",
            title: "Conflict",
            status: 409,
            detail: `Sensitive upstream trace: ${secretMarker}`,
            code: "idempotency_conflict",
          }),
        );
        return true;
      }
      return false;
    });

    const t = initTRPC.create();
    const guardedHttpProcedure = t.procedure.use(({ next }) => next());
    const appRouter = t.router({
      paymos: createPaymosRouter(t, {
        procedure: guardedHttpProcedure,
        apiKey: "pk_test_http",
        apiSecret: "sk_test_http_secret",
        clientOptions: { baseUrl: mock.url, retry: false },
        onError: (err, info) => {
          observedErrors.push({
            procedure: info.procedure,
            status: err instanceof PaymosApiError ? err.status : undefined,
          });
        },
      }),
    });
    type AppRouter = typeof appRouter;

    const httpServer = createHTTPServer({ router: appRouter });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    cleanupFns.push(
      () =>
        new Promise<void>((resolve) => {
          httpServer.closeAllConnections();
          httpServer.close(() => resolve());
        }),
    );
    const port = (httpServer.address() as AddressInfo).port;

    const client = createTRPCClient<AppRouter>({
      links: [httpBatchLink({ url: `http://127.0.0.1:${port}` })],
    });

    // Batched concurrent tRPC HTTP calls
    const [timeRes, invRes] = await Promise.all([
      client.paymos.system.time.query(),
      client.paymos.invoices.create.mutate({
        project_id: "prj_1",
        amount: "49.00",
        currency: "USD",
        external_order_id: "ord-1",
      }),
    ]);
    expect(timeRes.server_time).toBe(1700000000);
    expect(invRes.invoice_id).toBe("inv_created_1");

    // Upstream 409 maps to CONFLICT over HTTP without leaking secretMarker
    let clientErr: unknown;
    try {
      await client.paymos.invoices.get.query({ invoice_id: "inv_conflict" });
    } catch (err) {
      clientErr = err;
    }

    expect(clientErr).toBeDefined();
    const errObj = clientErr as { message: string; data?: { code?: string } };
    expect(errObj.data?.code).toBe("CONFLICT");
    expect(errObj.message).not.toContain(secretMarker);
    expect(errObj.message).not.toContain("idempotency_conflict");
    expect(observedErrors).toEqual([{ procedure: "invoices.get", status: 409 }]);

    // Disabled opt-in procedures return HTTP 404 NOT_FOUND over the wire
    const disabledRes = await fetch(`http://127.0.0.1:${port}/paymos.refunds.create`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref-blocked",
      }),
    });
    expect(disabledRes.status).toBe(404);
  });
});
