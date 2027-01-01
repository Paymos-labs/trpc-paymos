import type {
  AnyTRPCRootTypes,
  TRPCBuiltRouter,
  TRPCMutationProcedure,
  TRPCQueryProcedure,
  TRPCRouterBuilder,
} from "@trpc/server";
import { PaymosClient, type PaymosClientTransportOptions } from "./client.js";
import { PaymosConfigurationError } from "./errors.js";
import {
  BlockPaymentChannelInputSchema,
  CancelInvoiceInputSchema,
  CancelWithdrawalInputSchema,
  ConfirmInvoicePaymentInputSchema,
  CreateInvoiceInputSchema,
  CreatePaymentChannelInputSchema,
  CreateRefundInputSchema,
  CreateWithdrawalInputSchema,
  GetInvoiceInputSchema,
  GetPaymentChannelDepositInputSchema,
  GetPaymentChannelInputSchema,
  GetRefundInputSchema,
  GetWithdrawalInputSchema,
  ListInvoicesInputSchema,
  ListPaymentChannelsInputSchema,
  ListRefundsInputSchema,
  ListWithdrawalsInputSchema,
  ReadPaymentChannelDepositsInputSchema,
  SimulateInvoicePaymentInputSchema,
  SimulatePaymentChannelDepositInputSchema,
  SimulateRefundInputSchema,
  SimulateWithdrawalCompletionInputSchema,
  UnblockPaymentChannelInputSchema,
  type BlockPaymentChannelInput,
  type CancelInvoiceInput,
  type CancelWithdrawalInput,
  type ConfirmInvoicePaymentInput,
  type CreateInvoiceInput,
  type CreatePaymentChannelInput,
  type CreateRefundInput,
  type CreateWithdrawalInput,
  type GetInvoiceInput,
  type GetPaymentChannelDepositInput,
  type GetPaymentChannelInput,
  type GetRefundInput,
  type GetWithdrawalInput,
  type ListInvoicesInput,
  type ListPaymentChannelsInput,
  type ListRefundsInput,
  type ListWithdrawalsInput,
  type ReadPaymentChannelDepositsInput,
  type SimulateInvoicePaymentInput,
  type SimulatePaymentChannelDepositInput,
  type SimulateRefundInput,
  type SimulateWithdrawalCompletionInput,
  type UnblockPaymentChannelInput,
} from "./schemas.js";
import { mapPaymosErrorToTRPCError } from "./trpc-errors.js";
import type {
  Balance,
  Invoice,
  InvoiceListPage,
  PaymentChannel,
  PaymentChannelDeposit,
  PaymentChannelDepositFeedPage,
  PaymentChannelListPage,
  Refund,
  RefundListPage,
  ServerTimeResponse,
  Withdrawal,
  WithdrawalListPage,
} from "./types.js";

/**
 * Minimal structural interface matching any tRPC v11 `ProcedureBuilder` (including `t.procedure`
 * and user-defined middleware-wrapped procedures such as `protectedProcedure` or `adminProcedure`).
 */
export interface PaymosProcedureBuilderLike {
  input(schema: unknown): PaymosProcedureBuilderLike;
  query(resolver: (opts: { input: any; ctx: any; signal?: AbortSignal | undefined }) => any): any;
  mutation(resolver: (opts: { input: any; ctx: any; signal?: AbortSignal | undefined }) => any): any;
}

/**
 * Minimal structural interface matching the root object returned by `initTRPC.create()` or
 * `initTRPC.context<MyContext>().create()`.
 */
export interface PaymosTRPCBuilderLike<TRoot extends AnyTRPCRootTypes = AnyTRPCRootTypes> {
  readonly _config: { readonly $types: TRoot };
  readonly router: TRPCRouterBuilder<TRoot>;
  readonly procedure: PaymosProcedureBuilderLike;
}

export interface CreatePaymosRouterOptions<
  TEnableRefunds extends boolean = false,
  TEnablePayouts extends boolean = false,
  TEnableSandbox extends boolean = false,
> {
  /**
   * Pre-configured `PaymosClient` instance with Payment (`pk_*`) credentials.
   * Provide either `client` or `apiKey` + `apiSecret`.
   */
  readonly client?: PaymosClient | undefined;
  /** Paymos Payment API key (`pk_test_*` or `pk_live_*`) when not supplying `client`. */
  readonly apiKey?: string | undefined;
  /** Paymos Payment API secret (`sk_test_*` or `sk_live_*`) paired with `apiKey`. */
  readonly apiSecret?: string | undefined;
  /**
   * Dedicated `PaymosClient` instance configured with Payout (`rk_*`) credentials.
   * Required (or provide `payoutApiKey` + `payoutApiSecret`) whenever `enablePayouts: true`.
   */
  readonly payoutClient?: PaymosClient | undefined;
  /** Dedicated Paymos Payout API key (`rk_test_*` or `rk_live_*`) when `enablePayouts: true`. */
  readonly payoutApiKey?: string | undefined;
  /** Dedicated Paymos Payout API secret (`sk_test_*` or `sk_live_*`) paired with `payoutApiKey`. */
  readonly payoutApiSecret?: string | undefined;
  /** Optional `PaymosClient` transport overrides applied when constructing clients from keys. */
  readonly clientOptions?: PaymosClientTransportOptions | undefined;
  /**
   * Required middleware-protected base tRPC procedure used to wrap all Paymos payment procedures
   * (for example `protectedProcedure = t.procedure.use(authMiddleware)`).
   *
   * @security Fails closed at construction (`PaymosConfigurationError`) if omitted or if raw
   * unauthenticated `t.procedure` is passed directly.
   */
  readonly procedure: PaymosProcedureBuilderLike;
  /**
   * Optional dedicated middleware-protected base procedure for refund procedures (`refunds.*`).
   * Defaults to `procedure`. Rejects raw `t.procedure` with `PaymosConfigurationError`.
   */
  readonly refundProcedure?: PaymosProcedureBuilderLike | undefined;
  /**
   * Optional dedicated middleware-protected base procedure for payout & balance procedures
   * (`withdrawals.*`, `balances.*`). Defaults to `procedure`. Rejects raw `t.procedure` with
   * `PaymosConfigurationError`.
   */
  readonly payoutProcedure?: PaymosProcedureBuilderLike | undefined;
  /**
   * Opt-in flag to mount refund procedures (`refunds.create`, `refunds.get`, `refunds.list`, and
   * `refunds.simulate` when `enableSandbox: true`). Defaults to `false`.
   */
  readonly enableRefunds?: TEnableRefunds | undefined;
  /**
   * Opt-in flag to mount payout & balance procedures (`withdrawals.*`, `balances.get`).
   * Requires separate `payoutClient` or `payoutApiKey` + `payoutApiSecret`. Defaults to `false`.
   */
  readonly enablePayouts?: TEnablePayouts | undefined;
  /**
   * Opt-in flag to mount sandbox simulation mutations (`invoices.simulatePayment`,
   * `paymentChannels.simulateDeposit`, `refunds.simulate`, `withdrawals.simulateCompletion`).
   * Defaults to `false` and fails closed unless all configured clients use test keys (`pk_test_*` / `rk_test_*`).
   */
  readonly enableSandbox?: TEnableSandbox | undefined;
  /**
   * Optional server-side observability hook called when an upstream Paymos error occurs,
   * before it is converted into a client-safe `TRPCError`.
   */
  readonly onError?: ((error: unknown, info: { readonly procedure: string }) => void) | undefined;
}

type PaymosQuery<TRoot extends AnyTRPCRootTypes, TInput, TOutput> = TRPCQueryProcedure<{
  meta: TRoot["meta"];
  input: TInput;
  output: TOutput;
  errorShape: TRoot["errorShape"];
}>;

type PaymosMutation<TRoot extends AnyTRPCRootTypes, TInput, TOutput> = TRPCMutationProcedure<{
  meta: TRoot["meta"];
  input: TInput;
  output: TOutput;
  errorShape: TRoot["errorShape"];
}>;

type PaymosInvoicesRecord<
  TRoot extends AnyTRPCRootTypes,
  TEnableSandbox extends boolean,
> = {
  create: PaymosMutation<TRoot, CreateInvoiceInput, Invoice>;
  get: PaymosQuery<TRoot, GetInvoiceInput, Invoice>;
  list: PaymosQuery<TRoot, ListInvoicesInput, InvoiceListPage>;
  cancel: PaymosMutation<TRoot, CancelInvoiceInput, Invoice>;
  confirmPayment: PaymosMutation<TRoot, ConfirmInvoicePaymentInput, Invoice>;
} & (TEnableSandbox extends true
  ? {
      simulatePayment: PaymosMutation<TRoot, SimulateInvoicePaymentInput, Invoice>;
    }
  : Record<never, never>);

type PaymosPaymentChannelsRecord<
  TRoot extends AnyTRPCRootTypes,
  TEnableSandbox extends boolean,
> = {
  create: PaymosMutation<TRoot, CreatePaymentChannelInput, PaymentChannel>;
  get: PaymosQuery<TRoot, GetPaymentChannelInput, PaymentChannel>;
  list: PaymosQuery<TRoot, ListPaymentChannelsInput, PaymentChannelListPage>;
  block: PaymosMutation<TRoot, BlockPaymentChannelInput, PaymentChannel>;
  unblock: PaymosMutation<TRoot, UnblockPaymentChannelInput, PaymentChannel>;
} & (TEnableSandbox extends true
  ? {
      simulateDeposit: PaymosMutation<
        TRoot,
        SimulatePaymentChannelDepositInput,
        PaymentChannelDeposit
      >;
    }
  : Record<never, never>);

type PaymosPaymentChannelDepositsRecord<TRoot extends AnyTRPCRootTypes> = {
  get: PaymosQuery<TRoot, GetPaymentChannelDepositInput, PaymentChannelDeposit>;
  read: PaymosQuery<TRoot, ReadPaymentChannelDepositsInput, PaymentChannelDepositFeedPage>;
};

type PaymosSystemRecord<TRoot extends AnyTRPCRootTypes> = {
  time: PaymosQuery<TRoot, void, ServerTimeResponse>;
};

type PaymosRefundsRecord<
  TRoot extends AnyTRPCRootTypes,
  TEnableSandbox extends boolean,
> = {
  create: PaymosMutation<TRoot, CreateRefundInput, Refund>;
  get: PaymosQuery<TRoot, GetRefundInput, Refund>;
  list: PaymosQuery<TRoot, ListRefundsInput, RefundListPage>;
} & (TEnableSandbox extends true
  ? {
      simulate: PaymosMutation<TRoot, SimulateRefundInput, Refund>;
    }
  : Record<never, never>);

type PaymosWithdrawalsRecord<
  TRoot extends AnyTRPCRootTypes,
  TEnableSandbox extends boolean,
> = {
  create: PaymosMutation<TRoot, CreateWithdrawalInput, Withdrawal>;
  get: PaymosQuery<TRoot, GetWithdrawalInput, Withdrawal>;
  list: PaymosQuery<TRoot, ListWithdrawalsInput, WithdrawalListPage>;
  cancel: PaymosMutation<TRoot, CancelWithdrawalInput, Withdrawal>;
} & (TEnableSandbox extends true
  ? {
      simulateCompletion: PaymosMutation<TRoot, SimulateWithdrawalCompletionInput, Withdrawal>;
    }
  : Record<never, never>);

type PaymosBalancesRecord<TRoot extends AnyTRPCRootTypes> = {
  get: PaymosQuery<TRoot, void, Balance[]>;
};

export type PaymosRouterRecord<
  TRoot extends AnyTRPCRootTypes,
  TEnableRefunds extends boolean = false,
  TEnablePayouts extends boolean = false,
  TEnableSandbox extends boolean = false,
> = {
  invoices: PaymosInvoicesRecord<TRoot, TEnableSandbox>;
  paymentChannels: PaymosPaymentChannelsRecord<TRoot, TEnableSandbox>;
  paymentChannelDeposits: PaymosPaymentChannelDepositsRecord<TRoot>;
  system: PaymosSystemRecord<TRoot>;
} & (TEnableRefunds extends true
  ? { refunds: PaymosRefundsRecord<TRoot, TEnableSandbox> }
  : Record<never, never>) &
  (TEnablePayouts extends true
    ? {
        withdrawals: PaymosWithdrawalsRecord<TRoot, TEnableSandbox>;
        balances: PaymosBalancesRecord<TRoot>;
      }
    : Record<never, never>);

export type PaymosRouter<
  TRoot extends AnyTRPCRootTypes,
  TEnableRefunds extends boolean = false,
  TEnablePayouts extends boolean = false,
  TEnableSandbox extends boolean = false,
> = TRPCBuiltRouter<TRoot, PaymosRouterRecord<TRoot, TEnableRefunds, TEnablePayouts, TEnableSandbox>>;

function pickClientTransportOptions(
  clientOptions: PaymosClientTransportOptions | undefined,
): PaymosClientTransportOptions {
  if (clientOptions === undefined) {
    return {};
  }
  if (typeof clientOptions !== "object" || clientOptions === null || Array.isArray(clientOptions)) {
    throw new PaymosConfigurationError("createPaymosRouter() clientOptions must be a plain object.");
  }

  let retry: PaymosClientTransportOptions["retry"] = undefined;
  if (clientOptions.retry === false) {
    retry = false;
  } else if (clientOptions.retry !== undefined) {
    if (typeof clientOptions.retry !== "object" || clientOptions.retry === null) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() clientOptions.retry must be false or an object.",
      );
    }
    retry = {
      maxRetries: clientOptions.retry.maxRetries,
      baseDelayMs: clientOptions.retry.baseDelayMs,
      maxRetryDelayMs: clientOptions.retry.maxRetryDelayMs,
    };
  }

  return {
    baseUrl: clientOptions.baseUrl,
    timeoutMs: clientOptions.timeoutMs,
    maxResponseBytes: clientOptions.maxResponseBytes,
    retry,
    fetch: clientOptions.fetch,
    clock: clientOptions.clock,
    sleep: clientOptions.sleep,
  };
}

function resolvePaymentClient(
  options: CreatePaymosRouterOptions<boolean, boolean, boolean>,
): PaymosClient {
  if (options.client !== undefined) {
    if (!(options.client instanceof PaymosClient)) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() client must be an instance of PaymosClient.",
      );
    }
    if (!options.client.hasPaymentCredentials) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() client must be configured with Payment API credentials (pk_test_* or pk_live_*).",
      );
    }
    return options.client;
  }

  if (options.apiKey !== undefined || options.apiSecret !== undefined) {
    const transport = pickClientTransportOptions(options.clientOptions);
    const client = new PaymosClient({
      baseUrl: transport.baseUrl,
      timeoutMs: transport.timeoutMs,
      maxResponseBytes: transport.maxResponseBytes,
      retry: transport.retry,
      fetch: transport.fetch,
      clock: transport.clock,
      sleep: transport.sleep,
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
    });
    if (!client.hasPaymentCredentials) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() apiKey must be a Paymos Payment key (pk_test_* or pk_live_*), not a Payout key (rk_*).",
      );
    }
    return client;
  }

  throw new PaymosConfigurationError(
    "createPaymosRouter() requires either `client` or `apiKey` + `apiSecret` (Payment key pk_*).",
  );
}

function resolvePayoutClient(
  options: CreatePaymosRouterOptions<boolean, boolean, boolean>,
  paymentClient: PaymosClient,
): PaymosClient {
  if (options.payoutClient !== undefined) {
    if (!(options.payoutClient instanceof PaymosClient)) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() payoutClient must be an instance of PaymosClient.",
      );
    }
    if (options.payoutClient === paymentClient) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() with enablePayouts: true requires a dedicated payoutClient separate from the payment client.",
      );
    }
    if (!options.payoutClient.hasPayoutCredentials) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() payoutClient must be configured with Payout API credentials (rk_test_* or rk_live_*).",
      );
    }
    return options.payoutClient;
  }

  if (options.payoutApiKey !== undefined || options.payoutApiSecret !== undefined) {
    const transport = pickClientTransportOptions(options.clientOptions);
    const payoutClient = new PaymosClient({
      baseUrl: transport.baseUrl,
      timeoutMs: transport.timeoutMs,
      maxResponseBytes: transport.maxResponseBytes,
      retry: transport.retry,
      fetch: transport.fetch,
      clock: transport.clock,
      sleep: transport.sleep,
      payoutApiKey: options.payoutApiKey,
      payoutApiSecret: options.payoutApiSecret,
    });
    if (!payoutClient.hasPayoutCredentials) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() payoutApiKey must be a Paymos Payout key (rk_test_* or rk_live_*).",
      );
    }
    return payoutClient;
  }

  throw new PaymosConfigurationError(
    "createPaymosRouter() with enablePayouts: true requires a separate `payoutClient` or `payoutApiKey` + `payoutApiSecret` (rk_test_* / rk_live_*).",
  );
}

function isProcedureBuilderLike(value: unknown): value is PaymosProcedureBuilderLike {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as PaymosProcedureBuilderLike).input === "function" &&
    typeof (value as PaymosProcedureBuilderLike).query === "function" &&
    typeof (value as PaymosProcedureBuilderLike).mutation === "function"
  );
}

/**
 * Creates a drop-in typed tRPC v11 router for the Paymos Merchant API v1.
 *
 * Security-first defaults:
 * - Requires a middleware-protected `procedure` (for example `protectedProcedure = t.procedure.use(...)`)
 *   so your host application's authentication and RBAC middleware runs before every Paymos call.
 *   Omitting `procedure` or passing raw `t.procedure` (including in `refundProcedure` or
 *   `payoutProcedure`) throws `PaymosConfigurationError`.
 * - Refunds (`enableRefunds`), payouts (`enablePayouts`), and sandbox simulations (`enableSandbox`)
 *   are all **disabled by default** and strictly opt-in.
 * - Enabling payouts requires a separate `PaymosClient` (`payoutClient`) or Payout keypair
 *   (`payoutApiKey` / `payoutApiSecret`, `rk_*`) matching the payment client's environment.
 * - Enabling sandbox fails closed unless all configured clients use test keys (`pk_test_*` / `rk_test_*`).
 * - All upstream errors are mapped to safe `TRPCError` codes without forwarding raw upstream
 *   bodies, stack traces, or secrets to tRPC clients.
 */
export function createPaymosRouter<
  TRoot extends AnyTRPCRootTypes,
  const TEnableRefunds extends boolean = false,
  const TEnablePayouts extends boolean = false,
  const TEnableSandbox extends boolean = false,
>(
  t: PaymosTRPCBuilderLike<TRoot>,
  options: CreatePaymosRouterOptions<TEnableRefunds, TEnablePayouts, TEnableSandbox>,
): PaymosRouter<TRoot, TEnableRefunds, TEnablePayouts, TEnableSandbox> {
  if (!t || typeof t.router !== "function" || !t.procedure) {
    throw new PaymosConfigurationError(
      "createPaymosRouter() requires a tRPC v11 instance created via initTRPC.create().",
    );
  }
  if (!options || typeof options !== "object") {
    throw new PaymosConfigurationError("createPaymosRouter() options are required.");
  }

  if (!isProcedureBuilderLike(options.procedure)) {
    throw new PaymosConfigurationError(
      "createPaymosRouter() requires a middleware-protected `procedure` (for example `t.procedure.use(authMiddleware)`).",
    );
  }
  if (options.procedure === t.procedure) {
    throw new PaymosConfigurationError(
      "createPaymosRouter() rejects raw unauthenticated `t.procedure`. Pass a middleware-wrapped procedure (for example `t.procedure.use(authMiddleware)`).",
    );
  }
  if (options.refundProcedure !== undefined) {
    if (!isProcedureBuilderLike(options.refundProcedure)) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() refundProcedure must be a tRPC procedure builder.",
      );
    }
    if (options.refundProcedure === t.procedure) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() rejects raw unauthenticated `t.procedure` for `refundProcedure`. Pass a middleware-wrapped procedure.",
      );
    }
  }
  if (options.payoutProcedure !== undefined) {
    if (!isProcedureBuilderLike(options.payoutProcedure)) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() payoutProcedure must be a tRPC procedure builder.",
      );
    }
    if (options.payoutProcedure === t.procedure) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() rejects raw unauthenticated `t.procedure` for `payoutProcedure`. Pass a middleware-wrapped procedure.",
      );
    }
  }

  const enableRefunds = options.enableRefunds === true;
  const enablePayouts = options.enablePayouts === true;
  const enableSandbox = options.enableSandbox === true;

  const paymentClient = resolvePaymentClient(options);
  const payoutClient = enablePayouts ? resolvePayoutClient(options, paymentClient) : null;

  if (payoutClient) {
    if (
      paymentClient.keyEnvironment === null ||
      payoutClient.keyEnvironment === null ||
      paymentClient.keyEnvironment !== payoutClient.keyEnvironment
    ) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() payment client and payout client must belong to the same environment (both test or both live).",
      );
    }
  }

  if (enableSandbox) {
    const paymentIsTest = paymentClient.keyEnvironment === "test";
    const payoutIsTest = !payoutClient || payoutClient.keyEnvironment === "test";
    if (!paymentIsTest || !payoutIsTest) {
      throw new PaymosConfigurationError(
        "createPaymosRouter() enableSandbox: true requires test Paymos API keys (pk_test_* / rk_test_*); live or unverified keys are rejected.",
      );
    }
  }

  const baseProcedure = options.procedure;
  const refundProc = options.refundProcedure ?? baseProcedure;
  const payoutProc = options.payoutProcedure ?? baseProcedure;

  async function execute<T>(procedureName: string, fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (error) {
      try {
        options.onError?.(error, { procedure: procedureName });
      } catch {
        // Never allow observer errors to interfere with safe TRPCError mapping.
      }
      throw mapPaymosErrorToTRPCError(error);
    }
  }

  const invoicesProcedures: Record<string, unknown> = {
    create: baseProcedure
      .input(CreateInvoiceInputSchema)
      .mutation(({ input, signal }) =>
        execute("invoices.create", () => paymentClient.createInvoice(input, { signal })),
      ),
    get: baseProcedure
      .input(GetInvoiceInputSchema)
      .query(({ input, signal }) =>
        execute("invoices.get", () => paymentClient.getInvoice(input.invoice_id, { signal })),
      ),
    list: baseProcedure
      .input(ListInvoicesInputSchema)
      .query(({ input, signal }) =>
        execute("invoices.list", () => paymentClient.listInvoices(input ?? {}, { signal })),
      ),
    cancel: baseProcedure
      .input(CancelInvoiceInputSchema)
      .mutation(({ input, signal }) =>
        execute("invoices.cancel", () =>
          paymentClient.cancelInvoice(input.invoice_id, input.reason, { signal }),
        ),
      ),
    confirmPayment: baseProcedure
      .input(ConfirmInvoicePaymentInputSchema)
      .mutation(({ input, signal }) =>
        execute("invoices.confirmPayment", () =>
          paymentClient.confirmInvoicePayment(
            input.invoice_id,
            { currency: input.currency, network: input.network },
            { signal },
          ),
        ),
      ),
  };

  if (enableSandbox) {
    invoicesProcedures.simulatePayment = baseProcedure
      .input(SimulateInvoicePaymentInputSchema)
      .mutation(({ input, signal }) =>
        execute("invoices.simulatePayment", () =>
          paymentClient.simulateInvoicePayment(input.invoice_id, input.stage, { signal }),
        ),
      );
  }

  const paymentChannelsProcedures: Record<string, unknown> = {
    create: baseProcedure
      .input(CreatePaymentChannelInputSchema)
      .mutation(({ input, signal }) =>
        execute("paymentChannels.create", () =>
          paymentClient.createPaymentChannel(input, { signal }),
        ),
      ),
    get: baseProcedure
      .input(GetPaymentChannelInputSchema)
      .query(({ input, signal }) =>
        execute("paymentChannels.get", () =>
          paymentClient.getPaymentChannel(input.payment_channel_id, { signal }),
        ),
      ),
    list: baseProcedure
      .input(ListPaymentChannelsInputSchema)
      .query(({ input, signal }) =>
        execute("paymentChannels.list", () =>
          paymentClient.listPaymentChannels(input ?? {}, { signal }),
        ),
      ),
    block: baseProcedure
      .input(BlockPaymentChannelInputSchema)
      .mutation(({ input, signal }) =>
        execute("paymentChannels.block", () =>
          paymentClient.blockPaymentChannel(input.payment_channel_id, { signal }),
        ),
      ),
    unblock: baseProcedure
      .input(UnblockPaymentChannelInputSchema)
      .mutation(({ input, signal }) =>
        execute("paymentChannels.unblock", () =>
          paymentClient.unblockPaymentChannel(input.payment_channel_id, { signal }),
        ),
      ),
  };

  if (enableSandbox) {
    paymentChannelsProcedures.simulateDeposit = baseProcedure
      .input(SimulatePaymentChannelDepositInputSchema)
      .mutation(({ input, signal }) =>
        execute("paymentChannels.simulateDeposit", () =>
          paymentClient.simulatePaymentChannelDeposit(
            input.payment_channel_id,
            {
              amount: input.amount,
              currency: input.currency,
              network: input.network,
              stage: input.stage,
            },
            { signal },
          ),
        ),
      );
  }

  const paymentChannelDepositsProcedures: Record<string, unknown> = {
    get: baseProcedure
      .input(GetPaymentChannelDepositInputSchema)
      .query(({ input, signal }) =>
        execute("paymentChannelDeposits.get", () =>
          paymentClient.getPaymentChannelDeposit(input.deposit_id, { signal }),
        ),
      ),
    read: baseProcedure
      .input(ReadPaymentChannelDepositsInputSchema)
      .query(({ input, signal }) =>
        execute("paymentChannelDeposits.read", () =>
          paymentClient.readPaymentChannelDeposits(input ?? {}, { signal }),
        ),
      ),
  };

  const systemProcedures: Record<string, unknown> = {
    time: baseProcedure.query(({ signal }) =>
      execute("system.time", () => paymentClient.getTime({ signal })),
    ),
  };

  const routerRecord: Record<string, any> = {
    invoices: invoicesProcedures,
    paymentChannels: paymentChannelsProcedures,
    paymentChannelDeposits: paymentChannelDepositsProcedures,
    system: systemProcedures,
  };

  if (enableRefunds) {
    const refundsProcedures: Record<string, unknown> = {
      create: refundProc
        .input(CreateRefundInputSchema)
        .mutation(({ input, signal }) =>
          execute("refunds.create", () => paymentClient.createRefund(input, { signal })),
        ),
      get: refundProc
        .input(GetRefundInputSchema)
        .query(({ input, signal }) =>
          execute("refunds.get", () => paymentClient.getRefund(input.refund_id, { signal })),
        ),
      list: refundProc
        .input(ListRefundsInputSchema)
        .query(({ input, signal }) =>
          execute("refunds.list", () => paymentClient.listRefunds(input ?? {}, { signal })),
        ),
    };

    if (enableSandbox) {
      refundsProcedures.simulate = refundProc
        .input(SimulateRefundInputSchema)
        .mutation(({ input, signal }) =>
          execute("refunds.simulate", () =>
            paymentClient.simulateRefund(input.refund_id, input.status, { signal }),
          ),
        );
    }

    routerRecord.refunds = refundsProcedures;
  }

  if (enablePayouts && payoutClient) {
    const withdrawalsProcedures: Record<string, unknown> = {
      create: payoutProc
        .input(CreateWithdrawalInputSchema)
        .mutation(({ input, signal }) =>
          execute("withdrawals.create", () => payoutClient.createWithdrawal(input, { signal })),
        ),
      get: payoutProc
        .input(GetWithdrawalInputSchema)
        .query(({ input, signal }) =>
          execute("withdrawals.get", () =>
            payoutClient.getWithdrawal(input.withdrawal_id, { signal }),
          ),
        ),
      list: payoutProc
        .input(ListWithdrawalsInputSchema)
        .query(({ input, signal }) =>
          execute("withdrawals.list", () => payoutClient.listWithdrawals(input ?? {}, { signal })),
        ),
      cancel: payoutProc
        .input(CancelWithdrawalInputSchema)
        .mutation(({ input, signal }) =>
          execute("withdrawals.cancel", () =>
            payoutClient.cancelWithdrawal(input.withdrawal_id, input.reason, { signal }),
          ),
        ),
    };

    if (enableSandbox) {
      withdrawalsProcedures.simulateCompletion = payoutProc
        .input(SimulateWithdrawalCompletionInputSchema)
        .mutation(({ input, signal }) =>
          execute("withdrawals.simulateCompletion", () =>
            payoutClient.simulateWithdrawalCompletion(input.withdrawal_id, { signal }),
          ),
        );
    }

    routerRecord.withdrawals = withdrawalsProcedures;
    routerRecord.balances = {
      get: payoutProc.query(({ signal }) =>
        execute("balances.get", () => payoutClient.getBalances({ signal })),
      ),
    };
  }

  return t.router(routerRecord) as unknown as PaymosRouter<
    TRoot,
    TEnableRefunds,
    TEnablePayouts,
    TEnableSandbox
  >;
}
