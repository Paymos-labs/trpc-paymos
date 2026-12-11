import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { inspect } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import {
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  isValidBaseUrl,
  redactSecrets,
  signRequestHeaders,
} from "../src/index.js";

const servers: Server[] = [];

async function startServer(
  handler: (req: IncomingMessage, res: ServerResponse, rawBody: string) => void | Promise<void>,
): Promise<{ url: string; server: Server }> {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      void Promise.resolve(handler(req, res, rawBody)).catch(() => {
        if (!res.headersSent) {
          res.statusCode = 500;
          res.end("server error");
        }
      });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  const addr = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${addr.port}`, server };
}

afterEach(async () => {
  while (servers.length > 0) {
    const srv = servers.pop()!;
    srv.closeAllConnections();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

describe("PaymosClient security, signing, and transport controls", () => {
  it("enforces strict anti-SSRF baseUrl validation (public HTTPS + exact loopback only)", () => {
    for (const valid of [
      "https://api.paymos.io",
      "https://api.paymos.io/",
      "https://sandbox.example.com:8443",
      "http://localhost:8080",
      "http://127.0.0.1:9999",
      "http://[::1]:9999",
      "https://127.0.0.1:8443",
    ]) {
      expect(isValidBaseUrl(valid)).toBe(true);
    }

    for (const invalid of [
      "",
      "http://api.paymos.io",
      "http://example.com",
      "https://user:pass@api.paymos.io",
      "https://@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?foo=1",
      "https://api.paymos.io#frag",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://192.168.1.1",
      "https://172.16.0.1",
      "https://127.0.0.2",
      "https://0.0.0.0",
      "https://[::ffff:127.0.0.1]",
      "https://[fe80::1]",
      "https://[fc00::1]",
      "https://metadata",
      "https://internal.local",
      "https://service.internal",
      "https://api.paymos.io\\",
      "https://localhost.",
    ]) {
      expect(isValidBaseUrl(invalid)).toBe(false);
    }

    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_1",
          apiSecret: "sk_test_1",
          baseUrl: "https://169.254.169.254",
        }),
    ).toThrow(PaymosConfigurationError);
  });

  it("signs requests with exact HMAC-SHA256 Authorization & X-Request-Timestamp headers and sends GET /v1/time unauthenticated", async () => {
    const observed: Array<{
      method: string | undefined;
      url: string | undefined;
      auth: string | undefined;
      ts: string | undefined;
      body: string;
    }> = [];

    const { url } = await startServer((req, res, rawBody) => {
      observed.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        ts: req.headers["x-request-timestamp"] as string | undefined,
        body: rawBody,
      });

      if (req.url === "/v1/time") {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ server_time: 1700000000 }));
        return;
      }

      if (req.method === "POST" && req.url === "/v1/invoices") {
        res.statusCode = 201;
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            invoice_id: "inv_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_1",
            order: { external_id: "ord-1", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }

      res.statusCode = 404;
      res.end("{}");
    });

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl: url,
      clock: () => 1_700_000_000_000,
    });

    const time = await client.getTime();
    expect(time.server_time).toBe(1700000000);
    expect(observed[0]?.auth).toBeUndefined();
    expect(observed[0]?.ts).toBeUndefined();

    const invoice = await client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-1",
    });
    expect(invoice.invoice_id).toBe("inv_1");

    const expectedSigned = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body: observed[1]!.body,
    });
    expect(observed[1]?.auth).toBe(expectedSigned.authorization);
    expect(observed[1]?.ts).toBe("1700000000");
  });

  it("refuses 302 redirects without following them or forwarding credentials", async () => {
    let targetHit = false;
    const target = await startServer((_req, res) => {
      targetHit = true;
      res.end('{"leaked":true}');
    });

    const redirector = await startServer((_req, res) => {
      res.statusCode = 302;
      res.setHeader("location", `${target.url}/steal`);
      res.end();
    });

    const client = new PaymosClient({
      apiKey: "pk_test_redirect",
      apiSecret: "sk_test_redirect_secret",
      baseUrl: redirector.url,
      retry: false,
    });

    await expect(client.getInvoice("inv_1")).rejects.toThrow(/redirect/i);
    expect(targetHit).toBe(false);
  });

  it("aborts streaming responses that exceed maxResponseBytes (chunked without Content-Length)", async () => {
    const { url } = await startServer((_req, res) => {
      res.setHeader("content-type", "application/json");
      // Chunked transfer encoding (no Content-Length) exceeding 256 bytes
      res.write('{"data":"');
      res.write("x".repeat(600));
      res.end('"}');
    });

    const client = new PaymosClient({
      apiKey: "pk_test_cap",
      apiSecret: "sk_test_cap_secret",
      baseUrl: url,
      maxResponseBytes: 256,
      retry: false,
    });

    await expect(client.getInvoice("inv_1")).rejects.toThrow(/maxResponseBytes/);
  });

  it("aborts requests that stall past timeoutMs (both headers and mid-body)", async () => {
    const { url } = await startServer((req, res) => {
      if (req.url === "/v1/invoices/inv_slow_body") {
        res.statusCode = 200;
        res.setHeader("content-type", "application/json");
        res.write('{"invoice_id":');
        // Never finishes body within timeout
        const timer = setTimeout(() => {
          if (!res.writableEnded) res.end('"inv_slow_body"}');
        }, 1_000);
        res.on("close", () => clearTimeout(timer));
        return;
      }
      // Stalled headers
      const timer = setTimeout(() => {
        if (!res.writableEnded) res.end("{}");
      }, 1_000);
      res.on("close", () => clearTimeout(timer));
    });

    const client = new PaymosClient({
      apiKey: "pk_test_timeout",
      apiSecret: "sk_test_timeout_secret",
      baseUrl: url,
      timeoutMs: 80,
      retry: false,
    });

    await expect(client.getInvoice("inv_slow_headers")).rejects.toThrow(PaymosError);
    await expect(client.getInvoice("inv_slow_body")).rejects.toThrow(PaymosError);
  });

  it("retries safe GET requests on 500/429 but NEVER retries POST mutations", async () => {
    let getAttempts = 0;
    let postAttempts = 0;

    const { url } = await startServer((req, res) => {
      if (req.method === "GET" && req.url === "/v1/invoices/inv_flaky") {
        getAttempts += 1;
        if (getAttempts === 1) {
          res.statusCode = 500;
          res.end('{"title":"Internal","status":500,"detail":"transient"}');
          return;
        }
        if (getAttempts === 2) {
          res.statusCode = 429;
          res.setHeader("retry-after", "0");
          res.end('{"title":"Too Many Requests","status":429,"detail":"slow down"}');
          return;
        }
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            invoice_id: "inv_flaky",
            project_id: "prj_1",
            status: "paid",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_flaky",
            order: { external_id: "ord-1", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }

      if (req.method === "POST" && req.url === "/v1/invoices") {
        postAttempts += 1;
        res.statusCode = 500;
        res.end('{"title":"Internal","status":500,"detail":"boom"}');
        return;
      }

      res.statusCode = 404;
      res.end("{}");
    });

    const client = new PaymosClient({
      apiKey: "pk_test_retry",
      apiSecret: "sk_test_retry_secret",
      baseUrl: url,
      retry: { maxRetries: 2, baseDelayMs: 5 },
      sleep: async () => undefined,
    });

    const recovered = await client.getInvoice("inv_flaky");
    expect(recovered.invoice_id).toBe("inv_flaky");
    expect(getAttempts).toBe(3);

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-no-retry",
      }),
    ).rejects.toThrow(PaymosApiError);
    expect(postAttempts).toBe(1);
  });

  it("redacts secrets in PaymosApiError, client.toJSON(), and util.inspect()", async () => {
    const secret = "sk_test_super_sensitive_9999";
    const key = "pk_test_visible_key_9999";

    const { url } = await startServer((_req, res) => {
      res.statusCode = 401;
      res.setHeader("content-type", "application/problem+json");
      res.setHeader("authorization", `HMAC-SHA256 ${key}:leaked_sig`);
      res.end(
        JSON.stringify({
          type: "about:blank",
          title: "Unauthorized",
          status: 401,
          detail: `Bad secret ${secret} for key ${key}`,
          code: "invalid_signature",
        }),
      );
    });

    const client = new PaymosClient({
      apiKey: key,
      apiSecret: secret,
      baseUrl: url,
      retry: false,
    });

    const jsonStr = JSON.stringify(client);
    const inspected = inspect(client);
    expect(jsonStr).not.toContain(secret);
    expect(jsonStr).not.toContain(key);
    expect(inspected).not.toContain(secret);
    expect(inspected).not.toContain(key);

    let caught: unknown;
    try {
      await client.getInvoice("inv_1");
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.message).not.toContain(secret);
    expect(apiErr.message).not.toContain(key);
    expect(apiErr.rawBody).not.toContain(secret);
    expect(apiErr.rawBody).not.toContain(key);
    expect(apiErr.headers.get("authorization")).toBe("[REDACTED]");
    expect(JSON.stringify(apiErr)).not.toContain(secret);
  });

  it("redacts secrets encoded with \\u002B, \\u0073, multi-level \\u005cu0073, \\/, and URL-encoding (HIGH-5)", async () => {
    const plusSecret = "sk_test_abc+cd9876543210==";
    const slashSecret = "sk_test_abc/def9876543210==";

    const encodedPayloads = [
      // Raw JSON with \u002B unicode escape
      `{"type":"about:blank","title":"Auth","status":401,"code":"auth_err","detail":"bad sk_test_abc\\u002Bcd9876543210=="}`,
      // Raw JSON with \u0073 + \u002B escapes
      `{"type":"about:blank","title":"Auth","status":401,"code":"auth_err","detail":"bad \\u0073k_test_abc\\u002Bcd9876543210=="}`,
      // Multi-level \u005cu0073 escape inside JSON string
      `{"type":"about:blank","title":"Auth","status":401,"code":"auth_err","detail":"bad \\\\u005cu0073k_test_abc\\\\u002Bcd9876543210=="}`,
      // URL-encoded lowercase & uppercase
      `{"type":"about:blank","title":"Auth","status":401,"code":"auth_err","detail":"bad sk_test_abc%2bcd9876543210%3d%3d and sk_test_abc%252Bcd9876543210%253D%253D"}`,
    ];

    let idx = 0;
    const { url } = await startServer((_req, res) => {
      res.statusCode = 401;
      res.setHeader("content-type", "application/problem+json");
      const body = encodedPayloads[idx] ?? `{"type":"about:blank","title":"Auth","status":401,"code":"auth_err","detail":"bad sk_test_abc\\/def9876543210=="}`;
      idx += 1;
      res.end(body);
    });

    const clientPlus = new PaymosClient({
      apiKey: "pk_test_redact_plus",
      apiSecret: plusSecret,
      baseUrl: url,
      retry: false,
    });

    for (let i = 0; i < encodedPayloads.length; i += 1) {
      let caught: unknown;
      try {
        await clientPlus.getInvoice("inv_1");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(PaymosApiError);
      const apiErr = caught as PaymosApiError;
      expect(apiErr.code).toBe("auth_err");
      for (const view of [
        apiErr.rawBody,
        apiErr.detail ?? "",
        apiErr.message,
        JSON.stringify(apiErr.problem),
        JSON.stringify(apiErr),
        inspect(apiErr),
      ]) {
        expect(view).not.toContain("abc+cd9876543210==");
        expect(view).not.toContain("9876543210");
        expect(view).not.toContain(plusSecret);
      }
    }

    const clientSlash = new PaymosClient({
      apiKey: "pk_test_redact_slash",
      apiSecret: slashSecret,
      baseUrl: url,
      retry: false,
    });
    let slashCaught: unknown;
    try {
      await clientSlash.getInvoice("inv_1");
    } catch (err) {
      slashCaught = err;
    }
    expect(slashCaught).toBeInstanceOf(PaymosApiError);
    const slashErr = slashCaught as PaymosApiError;
    expect(slashErr.code).toBe("auth_err");
    expect(slashErr.rawBody).not.toContain("def9876543210");
    expect(slashErr.detail ?? "").not.toContain("def9876543210");
    expect(slashErr.message).not.toContain("def9876543210");
  });

  it("handles \\xXX, \\u{...}, multi-level \\u005cxXX, multiline \\n JSON, preserves unrelated escapes/JSON validity, and runs in O(N) time (HIGH-3, MEDIUM-1, LOW-3)", () => {
    // \xXX, \u{...}, multi-level \u005cxXX, custom explicit secret \x31\x32\x33
    const hexCases: Array<[string, readonly string[], string]> = [
      ["err \\x73k_live_abcdef123456", [], "abcdef123456"],
      ["err sk_live_abcdef\\x2b123456", [], "123456"],
      ["err \\u005cx73k_live_abcdef123456", [], "abcdef123456"],
      ["err sk_live_abc\\u{2b}def123456", [], "def123456"],
      ["err my_custom_secret\\x31\\x32\\x33", ["my_custom_secret123"], "my_custom_secret"],
    ];
    for (const [raw, secrets, canary] of hexCases) {
      const redacted = redactSecrets(raw, secrets);
      expect(redacted, raw).not.toContain(canary);
      expect(redacted, raw).toContain("[REDACTED]");
    }

    // Preserves unrelated JSON escapes (\u0022, \u005c) so rawBody remains valid parseable JSON!
    const quoteErr = buildApiError(
      400,
      '{"detail":"Quote \\u0022hello\\u0022 and sk_live_secret"}',
      new Headers(),
      ["sk_live_secret"],
    );
    expect(quoteErr.rawBody).not.toContain("sk_live_secret");
    expect(JSON.parse(quoteErr.rawBody)).toEqual({
      detail: 'Quote "hello" and [REDACTED]',
    });

    const pathErr = buildApiError(
      400,
      '{"detail":"Path \\u005ctest and sk_live_secret123"}',
      new Headers(),
      ["sk_live_secret123"],
    );
    expect(pathErr.rawBody).toContain("Path \\u005ctest");
    expect(pathErr.rawBody).not.toContain("sk_live_secret123");
    expect(JSON.parse(pathErr.rawBody)).toEqual({
      detail: "Path \\test and [REDACTED]",
    });

    // Multiline JSON \n immediately preceding whsec_ is redacted in BOTH rawBody and detail,
    // while benign identifier foo_whsec_bar stays intact
    const multilineErr = buildApiError(
      400,
      '{"detail":"Webhook failed:\\nwhsec_live_canary_999 and foo_whsec_bar"}',
      new Headers(),
    );
    expect(multilineErr.rawBody).not.toContain("whsec_live_canary_999");
    expect(multilineErr.detail ?? "").not.toContain("whsec_live_canary_999");
    expect(multilineErr.rawBody).toContain("foo_whsec_bar");
    expect(JSON.parse(multilineErr.rawBody)).toEqual({
      detail: "Webhook failed:\n[REDACTED] and foo_whsec_bar",
    });

    // Linear-time ReDoS check on 20,000 backslashes
    const startMs = performance.now();
    const pathological = `${"\\".repeat(20_000)}z`;
    expect(redactSecrets(pathological, [])).toBe(pathological);
    expect(performance.now() - startMs).toBeLessThan(200);

    // LOW-3: Object.create(null) error cause must never crash PaymosError constructor
    const nullProtoCause = Object.create(null) as unknown;
    const errWithNullProto = new PaymosError("failed", { cause: nullProtoCause });
    expect((errWithNullProto.cause as Error).message).toBe("[Unserializable error cause]");
  });

  it("handles Unicode case-expansion characters ('İ' U+0130) without offset drift or NaN span poisoning (HIGH-R3-1)", () => {
    // 1. Single 'İ' (U+0130): .toLowerCase() expands length from 1 -> 2, which must NOT drift spans or eat quotes
    const singleErr = buildApiError(
      401,
      '{"detail":"Merchant İstanbul failed auth: sk_live_abc%2bdef%3d%3d","trace_id":"tr_123"}',
      new Headers(),
      ["sk_live_abc+def=="],
    );
    expect(singleErr.rawBody).not.toContain("sk_live_abc");
    expect(singleErr.rawBody).not.toContain("%2bdef");
    expect(singleErr.detail ?? "").not.toContain("sk_live_abc");
    expect(JSON.parse(singleErr.rawBody)).toEqual({
      detail: "Merchant İstanbul failed auth: [REDACTED]",
      trace_id: "tr_123",
    });

    // 2. 40x 'İ' multi-secret payload: must NOT produce undefined/NaN spans or drop any secret redaction
    const multiErr = new PaymosError(
      `whsec_leaked_webhook_999 ${"İ".repeat(40)} pk_live_merchant_key_1234567890 sk_live_secret%2B1%3D%3D`,
      {
        secrets: ["sk_live_secret+1==", "pk_live_merchant_key_1234567890"],
      },
    );
    expect(multiErr.message).not.toContain("whsec_leaked_webhook_999");
    expect(multiErr.message).not.toContain("pk_live_merchant_key_1234567890");
    expect(multiErr.message).not.toContain("sk_live_secret");
    expect(multiErr.message).toBe(`[REDACTED] ${"İ".repeat(40)} [REDACTED] [REDACTED]`);

    // 3. Non-ASCII custom secret alongside 'İ' with lowercase percent-encoding
    expect(redactSecrets("İstanbul token=caf%c3%a9 end", ["café"])).toBe(
      "İstanbul token=[REDACTED] end",
    );
  });

  it("enforces strict key prefixes, secret environment matching, printable ASCII, and live HTTPS-only (HIGH-4, MEDIUM-4, LOW-4)", () => {
    // Reject invalid/swapped Payment apiKey prefixes and non-ASCII
    for (const badApiKey of [
      "rk_test_payout_in_payment_slot",
      "sk_test_secret_as_key",
      "whsec_webhook_as_key",
      "rs_test_legacy",
      "arbitrary_key",
      "pk_test_emoji_🚀",
      "pk_test_has:colon",
      "pk_test_has space",
    ]) {
      expect(
        () =>
          new PaymosClient({
            apiKey: badApiKey,
            apiSecret: "sk_test_valid_secret",
          }),
      ).toThrow(PaymosConfigurationError);
    }

    // Reject invalid/swapped Payout payoutApiKey prefixes
    for (const badPayoutKey of [
      "pk_test_payment_in_payout_slot",
      "sk_test_secret",
      "whsec_secret",
      "rs_test_legacy",
      "rk_test_emoji_🚀",
    ]) {
      expect(
        () =>
          new PaymosClient({
            payoutApiKey: badPayoutKey,
            payoutApiSecret: "sk_test_valid_secret",
          }),
      ).toThrow(PaymosConfigurationError);
    }

    // Reject forbidden secret prefixes, leading/trailing whitespace, empty-suffix sk_*, non-ASCII, and mismatched env (HIGH-4, MEDIUM-2)
    for (const badSecret of [
      "rs_test_forbidden",
      "pk_test_key_as_secret",
      "rk_test_key_as_secret",
      "whsec_webhook_as_secret",
      " sk_live_prod",
      "sk_test_trailing ",
      " whsec_secret",
      " rs_secret",
      " pk_live_key",
      "sk_test_",
      "sk_live_",
      "sk_test_emoji_🚀",
      "sk_live_mismatched_for_test_key",
    ]) {
      expect(
        () =>
          new PaymosClient({
            apiKey: "pk_test_valid",
            apiSecret: badSecret,
          }),
        badSecret,
      ).toThrow(PaymosConfigurationError);
    }

    // Reject mixed payment/payout environments
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_valid",
          apiSecret: "sk_test_valid",
          payoutApiKey: "rk_live_valid",
          payoutApiSecret: "sk_live_valid",
        }),
    ).toThrow(PaymosConfigurationError);

    // Reject cleartext http:// (even localhost / 127.0.0.1) for live keys (LOW-4)
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_live_prod",
          apiSecret: "sk_live_prod",
          baseUrl: "http://127.0.0.1:8080",
        }),
    ).toThrow(PaymosConfigurationError);

    expect(
      () =>
        new PaymosClient({
          payoutApiKey: "rk_live_prod",
          payoutApiSecret: "sk_live_prod",
          baseUrl: "http://localhost:8080",
        }),
    ).toThrow(PaymosConfigurationError);

    // Payout-only live client reports keyEnvironment === "live" and accepts https://
    const livePayout = new PaymosClient({
      payoutApiKey: "rk_live_prod",
      payoutApiSecret: "sk_live_prod",
      baseUrl: "https://api.paymos.io",
    });
    expect(livePayout.keyEnvironment).toBe("live");
    expect(livePayout.hasPayoutCredentials).toBe(true);
    expect(livePayout.hasPaymentCredentials).toBe(false);

    // signRequestHeaders rejects non-ASCII apiKey / apiSecret, leading/trailing whitespace, and empty-suffix sk_* (MEDIUM-2, MEDIUM-4, LOW-R3-4)
    expect(() =>
      signRequestHeaders({
        apiKey: "pk_test_🚀",
        apiSecret: "sk_test_ok",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/invoices",
      }),
    ).toThrow(TypeError);

    for (const badSignSecret of [" sk_test_ok", "sk_test_ok ", "sk_test_", "sk_live_", "SK_TEST_"]) {
      expect(
        () =>
          signRequestHeaders({
            apiKey: "pk_test_ok",
            apiSecret: badSignSecret,
            timestamp: 1700000000,
            method: "GET",
            path: "/v1/invoices",
          }),
        badSignSecret,
      ).toThrow(TypeError);
    }
  });

  it("rejects raw non-ASCII paths in client.request() before signing or calling fetch (LOW-4)", async () => {
    let fetchCalled = false;
    const client = new PaymosClient({
      apiKey: "pk_test_ascii_path",
      apiSecret: "sk_test_ascii_path",
      baseUrl: "https://api.paymos.io",
      fetch: async () => {
        fetchCalled = true;
        return new Response("{}");
      },
    });

    await expect(client.request("GET", "/v1/invoices/🚀")).rejects.toThrow(
      PaymosConfigurationError,
    );
    expect(fetchCalled).toBe(false);
  });

  it("counts Unicode scalars for emoji external_order_id and reason (MEDIUM-2)", async () => {
    const { url } = await startServer((req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          invoice_id: "inv_emoji",
          project_id: "prj_1",
          status: req.url?.endsWith("/cancel") ? "cancelled" : "awaiting_client",
          is_final: req.url?.endsWith("/cancel") ?? false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_emoji",
          order: { external_id: "🚀".repeat(100), amount: "10.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
      );
    });

    const client = new PaymosClient({
      apiKey: "pk_test_emoji",
      apiSecret: "sk_test_emoji",
      baseUrl: url,
      retry: false,
    });

    // 100 emoji = 100 Unicode scalars (200 UTF-16 code units, <= 128 scalar limit)
    const inv = await client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "🚀".repeat(100),
    });
    expect(inv.invoice_id).toBe("inv_emoji");

    // 400 emoji = 400 Unicode scalars (800 UTF-16 code units, <= 500 scalar limit)
    const cancelled = await client.cancelInvoice("inv_emoji", "🚀".repeat(400));
    expect(cancelled.status).toBe("cancelled");
  });

  it("retries safe GET on transient mid-body drops, does NOT retry maxResponseBytes overflow or POST, and refuses opaqueredirect (MEDIUM-3, LOW-5)", async () => {
    let getCalls = 0;
    let postCalls = 0;
    let overflowCalls = 0;

    const customFetch: typeof globalThis.fetch = async (input, init) => {
      const urlStr = String(input);
      if (urlStr.endsWith("/v1/invoices/inv_midbody_drop")) {
        getCalls += 1;
        if (getCalls === 1) {
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"invoice_id":'));
              controller.error(new Error("ECONNRESET mid-body"));
            },
          });
          return new Response(stream, { status: 200 });
        }
        return new Response(
          JSON.stringify({
            invoice_id: "inv_midbody_drop",
            project_id: "prj_1",
            status: "paid",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_midbody_drop",
            order: { external_id: "ord-1", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 200 },
        );
      }

      if (urlStr.endsWith("/v1/invoices/inv_overflow")) {
        overflowCalls += 1;
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode("x".repeat(512)));
            controller.close();
          },
        });
        return new Response(stream, { status: 200 });
      }

      if (urlStr.endsWith("/v1/invoices/inv_opaque")) {
        return {
          type: "opaqueredirect",
          status: 0,
          ok: false,
          headers: new Headers(),
          body: null,
        } as unknown as Response;
      }

      if (init?.method === "POST") {
        postCalls += 1;
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"invoice_id":'));
            controller.error(new Error("ECONNRESET mid-body on POST"));
          },
        });
        return new Response(stream, { status: 200 });
      }

      return new Response("{}", { status: 404 });
    };

    const client = new PaymosClient({
      apiKey: "pk_test_midbody",
      apiSecret: "sk_test_midbody",
      baseUrl: "https://api.paymos.io",
      maxResponseBytes: 350,
      retry: { maxRetries: 2, baseDelayMs: 1 },
      fetch: customFetch,
      sleep: async () => undefined,
    });

    const recovered = await client.getInvoice("inv_midbody_drop");
    expect(recovered.invoice_id).toBe("inv_midbody_drop");
    expect(getCalls).toBe(2);

    // maxResponseBytes overflow is non-retryable even on GET
    await expect(client.getInvoice("inv_overflow")).rejects.toThrow(/maxResponseBytes/);
    expect(overflowCalls).toBe(1);

    // opaqueredirect is refused
    await expect(client.getInvoice("inv_opaque")).rejects.toThrow(/redirect/i);

    // POST NEVER retries mid-body drops
    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-post-drop",
      }),
    ).rejects.toThrow(PaymosError);
    expect(postCalls).toBe(1);
  });
});
