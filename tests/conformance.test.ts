import { describe, expect, it } from "vitest";
import {
  buildCanonicalQuery,
  buildPaymosWebhookSignatureHeader,
  constructPaymosWebhookEvent,
  signRequestHeaders,
  verifyPaymosWebhook,
} from "../src/index.js";

describe("Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)", () => {
  it("matches post_signing canonical vector", () => {
    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body: '{"amount":"10.00"}',
    });

    expect(signed.bodyHash).toBe(
      "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    );
    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    );
    expect(signed.headers).toEqual({
      Authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
      "X-Request-Timestamp": "1700000000",
    });
  });

  it("matches post_empty_body_signing canonical vector (empty bodyHash, never sha256(''))", () => {
    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );
  });

  it("matches get_query_signing canonical vector with RFC 3986 sorting", () => {
    const query = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(query).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query,
      body: "",
    });

    expect(signed.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("matches webhook dual-v1 rotation canonical vector", () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const header =
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

    const result = verifyPaymosWebhook({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.matchedIndex).toBe(1);
      expect(result.signatureCount).toBe(2);
      expect(result.matchedSignature).toBe(
        "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      );
    }

    const event = constructPaymosWebhookEvent<{ invoice_id: string }>({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(event.event_id).toBe("evt_123");
    expect(event.event_type).toBe("invoice.paid");
    expect(event.data.invoice_id).toBe("inv_123");
  });

  it("matches TON webhook vectors (raw and friendly addresses, v1 and v2)", () => {
    const tonVectors = [
      {
        header:
          "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        rawBody:
          '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      },
      {
        header:
          "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        rawBody:
          '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      },
    ];

    for (const vec of tonVectors) {
      const event = constructPaymosWebhookEvent({
        secret: "whsec_sdk_fixture",
        signatureHeader: vec.header,
        rawBody: vec.rawBody,
        nowSeconds: 1700000000,
      });
      expect(event.version).toBeGreaterThanOrEqual(1);
    }

    const builtHeader = buildPaymosWebhookSignatureHeader({
      secret: "whsec_old",
      secondarySecret: "whsec_new",
      timestamp: 1700000000,
      rawBody: '{"ok":true}',
    });
    expect(builtHeader).toMatch(/^t=1700000000,v1=[0-9a-f]{64},v1=[0-9a-f]{64}$/);
  });
});
