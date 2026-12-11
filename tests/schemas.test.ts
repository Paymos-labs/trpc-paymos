import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  CancelInvoiceInputSchema,
  CreateInvoiceInputSchema,
  CreateRefundInputSchema,
  CreateWithdrawalInputSchema,
  GetInvoiceInputSchema,
  GetPaymentChannelDepositInputSchema,
  GetPaymentChannelInputSchema,
  GetWithdrawalInputSchema,
  InvoiceProductSchema,
  ListInvoicesInputSchema,
  ListRefundsInputSchema,
  MAX_PAYMOS_UNIX_TIMESTAMP,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosAmountSchema,
  PaymosUnixTimestampSchema,
  PaymosWithdrawalNetworkSchema,
  type CreateInvoiceInput,
} from "../src/schemas.js";

describe("Paymos canonical constants & Zod schemas", () => {
  it("matches exact canonical asset, fiat, network, and webhook event counts", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toHaveLength(5);
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("TRC20");
    expect(PAYMOS_DEPOSIT_NETWORKS).not.toContain("tron");
  });

  it("validates positive decimal amounts and rejects zero, negative, NaN, Infinity, scientific notation", () => {
    for (const valid of ["1", "0.01", "10.00", "99999999999999999999.123456789012345678"]) {
      expect(PaymosAmountSchema.safeParse(valid).success).toBe(true);
    }

    for (const invalid of [
      "",
      "0",
      "0.00",
      "-10.00",
      "+10.00",
      "01.50",
      "1e5",
      "1E-2",
      "NaN",
      "Infinity",
      " 10.00",
      "10.00 ",
      "10.",
      ".50",
    ]) {
      expect(PaymosAmountSchema.safeParse(invalid).success).toBe(false);
    }
  });

  it("enforces prefixed IDs across invoices, withdrawals, payment channels, and deposits", () => {
    expect(GetInvoiceInputSchema.safeParse({ invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX" }).success).toBe(true);
    expect(GetInvoiceInputSchema.safeParse({ invoice_id: "wdr_123" }).success).toBe(false);
    expect(GetWithdrawalInputSchema.safeParse({ withdrawal_id: "wdr_abc123" }).success).toBe(true);
    expect(GetWithdrawalInputSchema.safeParse({ withdrawal_id: "inv_abc123" }).success).toBe(false);
    expect(GetPaymentChannelInputSchema.safeParse({ payment_channel_id: "pc_abc" }).success).toBe(true);
    expect(GetPaymentChannelInputSchema.safeParse({ payment_channel_id: "pcd_abc" }).success).toBe(false);
    expect(GetPaymentChannelDepositInputSchema.safeParse({ deposit_id: "pcd_abc" }).success).toBe(true);
    expect(GetPaymentChannelDepositInputSchema.safeParse({ deposit_id: "pc_abc" }).success).toBe(false);
  });

  it("enforces crypto-only network on CreateInvoiceInputSchema and accepts all 45 fiat currencies without network", () => {
    for (const fiat of PAYMOS_FIAT_CURRENCIES) {
      const ok = CreateInvoiceInputSchema.safeParse({
        project_id: "prj_1",
        amount: "25.00",
        currency: fiat,
        external_order_id: `ord-${fiat}`,
      });
      expect(ok.success).toBe(true);
    }

    const fiatWithNetwork = CreateInvoiceInputSchema.safeParse({
      project_id: "prj_1",
      amount: "25.00",
      currency: "USD",
      network: "TRC20",
      external_order_id: "ord-bad",
    });
    expect(fiatWithNetwork.success).toBe(false);

    // Crypto-priced invoice may lock any of the 13 deposit networks including NEAR and SUI
    for (const net of PAYMOS_DEPOSIT_NETWORKS) {
      const cryptoOk = CreateInvoiceInputSchema.safeParse({
        project_id: "prj_1",
        amount: "10.50",
        currency: "USDT",
        network: net,
        external_order_id: `ord-${net}`,
      });
      expect(cryptoOk.success).toBe(true);
    }

    // Gold-backed XAUT invoice
    expect(
      CreateInvoiceInputSchema.safeParse({
        project_id: "prj_1",
        amount: "0.25",
        currency: "XAUT",
        network: "ERC20",
        external_order_id: "ord-xaut",
      }).success,
    ).toBe(true);
  });

  it("rejects deposit-only NEAR and SUI on withdrawal network schema with clear diagnostic", () => {
    for (const net of PAYMOS_WITHDRAWAL_NETWORKS) {
      expect(PaymosWithdrawalNetworkSchema.safeParse(net).success).toBe(true);
    }

    for (const depositOnly of ["NEAR", "SUI"]) {
      const result = CreateWithdrawalInputSchema.safeParse({
        destination_address: "0x1111111111111111111111111111111111111111",
        network: depositOnly,
        currency: "USDT",
        amount: "15.00",
        external_order_id: "payout-1",
      });
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.issues[0]?.message).toContain("deposit-only");
      }
    }
  });

  it("strictly rejects client-supplied amount/destination fields on CreateRefundInputSchema", () => {
    expect(
      CreateRefundInputSchema.safeParse({
        invoice_id: "inv_1",
        mode: "overpayment",
        external_order_id: "refund-1",
      }).success,
    ).toBe(true);

    for (const forbidden of [
      { amount: "5.00" },
      { currency: "USDT" },
      { network: "TRC20" },
      { destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb" },
      { address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb" },
      { parts: [] },
    ]) {
      expect(
        CreateRefundInputSchema.safeParse({
          invoice_id: "inv_1",
          mode: "full",
          external_order_id: "refund-2",
          ...forbidden,
        }).success,
      ).toBe(false);
    }
  });

  it("enforces cancellation reason 1..500 chars and pagination/timestamp bounds", () => {
    expect(
      CancelInvoiceInputSchema.safeParse({ invoice_id: "inv_1", reason: "Customer cancelled" })
        .success,
    ).toBe(true);
    expect(
      CancelInvoiceInputSchema.safeParse({ invoice_id: "inv_1", reason: "   " }).success,
    ).toBe(false);
    expect(
      CancelInvoiceInputSchema.safeParse({ invoice_id: "inv_1", reason: "a".repeat(501) }).success,
    ).toBe(false);

    expect(ListInvoicesInputSchema.safeParse({ limit: 1 }).success).toBe(true);
    expect(ListInvoicesInputSchema.safeParse({ limit: 100 }).success).toBe(true);
    expect(ListInvoicesInputSchema.safeParse({ limit: 0 }).success).toBe(false);
    expect(ListInvoicesInputSchema.safeParse({ limit: 101 }).success).toBe(false);
    expect(
      ListInvoicesInputSchema.safeParse({ created_from: 200, created_to: 100 }).success,
    ).toBe(false);
    expect(
      ListInvoicesInputSchema.safeParse({ status: ["paid", "paid"] }).success,
    ).toBe(false);

    expect(
      ListRefundsInputSchema.safeParse({
        created_from: "2026-12-01T00:00:00Z",
        created_to: "2026-12-02T00:00:00Z",
      }).success,
    ).toBe(true);
    expect(
      ListRefundsInputSchema.safeParse({
        created_from: "2026-12-02T00:00:00Z",
        created_to: "2026-12-01T00:00:00Z",
      }).success,
    ).toBe(false);
    expect(
      ListRefundsInputSchema.safeParse({
        created_from: "not-a-timestamp",
      }).success,
    ).toBe(false);
  });

  it("enforces PaymosUnixTimestampSchema upper bound (LOW-1) and ProductDescription raw length bound (LOW-2)", () => {
    expect(PaymosUnixTimestampSchema.safeParse(0).success).toBe(true);
    expect(PaymosUnixTimestampSchema.safeParse(MAX_PAYMOS_UNIX_TIMESTAMP).success).toBe(true);
    expect(PaymosUnixTimestampSchema.safeParse(MAX_PAYMOS_UNIX_TIMESTAMP + 1).success).toBe(false);
    expect(PaymosUnixTimestampSchema.safeParse(-1).success).toBe(false);

    // Trimmed length is 2, but raw whitespace padding > 2500 scalars must be rejected
    expect(
      InvoiceProductSchema.safeParse({
        title: "Plan",
        description: `${" ".repeat(2_600)}ok`,
        quantity: 1,
        unit_amount: "10.00",
      }).success,
    ).toBe(false);

    expect(
      InvoiceProductSchema.safeParse({
        title: "Plan",
        description: "a".repeat(2_000),
        quantity: 1,
        unit_amount: "10.00",
      }).success,
    ).toBe(true);

    // Compile-time check: CreateInvoiceInput and all Zod combinators are strictly typed and never collapse to any/unknown (HIGH-1)
    type IsAny<T> = 0 extends 1 & T ? true : false;
    type IsUnknown<T> = unknown extends T ? (IsAny<T> extends true ? false : true) : false;
    type AssertFalse<T extends false> = T;

    type _NotAnyInfer = AssertFalse<IsAny<z.infer<typeof CreateInvoiceInputSchema>>>;
    type _NotUnknownInfer = AssertFalse<IsUnknown<z.infer<typeof CreateInvoiceInputSchema>>>;
    type _NotAnyInput = AssertFalse<IsAny<z.input<typeof CreateInvoiceInputSchema>>>;
    type _NotAnyOutput = AssertFalse<IsAny<z.output<typeof CreateInvoiceInputSchema>>>;
    const _checks: [_NotAnyInfer, _NotUnknownInfer, _NotAnyInput, _NotAnyOutput] = [
      false,
      false,
      false,
      false,
    ];
    void _checks;

    const wrappedObj = z.object({ invoice: CreateInvoiceInputSchema });
    const amountArr = z.array(PaymosAmountSchema);
    const optionalInv = z.optional(CreateInvoiceInputSchema);
    const nullableAmt = z.nullable(PaymosAmountSchema);
    const unionAmt = z.union([PaymosAmountSchema, z.null()]);
    const recordAmt = z.record(z.string(), PaymosAmountSchema);

    const validInvoice: CreateInvoiceInput = {
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-1",
    };
    // @ts-expect-error - bogus property must fail strict TypeScript checking
    const _invalidInvoice: CreateInvoiceInput = { totallyBogus: true };
    void _invalidInvoice;

    expect(CreateInvoiceInputSchema.parse(validInvoice).project_id).toBe("prj_1");
    expect(wrappedObj.parse({ invoice: validInvoice }).invoice.currency).toBe("USD");
    expect(amountArr.parse(["10.00", "25.50"])).toEqual(["10.00", "25.50"]);
    expect(optionalInv.parse(undefined)).toBeUndefined();
    expect(nullableAmt.parse(null)).toBeNull();
    expect(unionAmt.parse("1.00")).toBe("1.00");
    expect(recordAmt.parse({ usdt: "5.00" })).toEqual({ usdt: "5.00" });
  });
});
