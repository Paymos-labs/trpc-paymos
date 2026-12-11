import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const rootDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
const distDir = resolve(rootDir, "dist");
const requireFromTest = createRequire(import.meta.url);

describe("Built package exports & declaration hygiene (CRITICAL-1, MEDIUM-1, MEDIUM-5)", () => {
  const hasDist = existsSync(resolve(distDir, "esm", "index.js"));

  it.skipIf(!hasDist)(
    "emits zero Zod-v3-only internal class types in dist/*/schemas.d.ts and zero Zod imports in dist/*/router.d.ts",
    () => {
      const forbiddenZodInternals =
        /\b(?:ZodEffects|ZodTypeDef|ZodEnum|ZodObject|ZodArray|ZodString|ZodNumber|ZodOptional|ZodUnion)\b/;
      const forbiddenRouterZodImport = /from\s+["']zod["']|import\(["']zod["']\)/;

      for (const relPath of ["esm/schemas.d.ts", "cjs/schemas.d.ts"]) {
        const content = readFileSync(resolve(distDir, relPath), "utf8");
        expect(content, relPath).not.toMatch(forbiddenZodInternals);
        expect(content, relPath).toContain('import type { ZodType } from "zod"');
      }

      for (const relPath of ["esm/router.d.ts", "cjs/router.d.ts"]) {
        const content = readFileSync(resolve(distDir, relPath), "utf8");
        expect(content, relPath).not.toMatch(forbiddenZodInternals);
        expect(content, relPath).not.toMatch(forbiddenRouterZodImport);
      }
    },
  );

  it.skipIf(!hasDist)(
    "keeps dist/*/webhooks.js and dist/*/errors.js free of @trpc/server and zod runtime imports",
    () => {
      const forbiddenRuntimeImport = /@trpc\/server|from\s+["']zod["']|require\(["']zod["']\)/;

      for (const relPath of [
        "esm/webhooks.js",
        "cjs/webhooks.js",
        "esm/errors.js",
        "cjs/errors.js",
      ]) {
        const content = readFileSync(resolve(distDir, relPath), "utf8");
        expect(content, relPath).not.toMatch(forbiddenRuntimeImport);
      }
    },
  );

  it.skipIf(!hasDist)("loads built ESM and CJS entrypoints & subpaths cleanly with export parity", async () => {
    const esmRoot = await import(pathToFileURL(resolve(distDir, "esm", "index.js")).href);
    const esmSchemas = await import(pathToFileURL(resolve(distDir, "esm", "schemas.js")).href);
    const esmWebhooks = await import(pathToFileURL(resolve(distDir, "esm", "webhooks.js")).href);

    const cjsRoot = requireFromTest(resolve(distDir, "cjs", "index.js")) as Record<string, unknown>;
    const cjsSchemas = requireFromTest(resolve(distDir, "cjs", "schemas.js")) as Record<string, unknown>;
    const cjsWebhooks = requireFromTest(resolve(distDir, "cjs", "webhooks.js")) as Record<string, unknown>;

    expect(typeof esmRoot.createPaymosRouter).toBe("function");
    expect(typeof cjsRoot.createPaymosRouter).toBe("function");
    expect(typeof esmRoot.mapPaymosErrorToTRPCError).toBe("function");
    expect(typeof cjsRoot.mapPaymosErrorToTRPCError).toBe("function");

    // MEDIUM-1: constants re-exported from @paymos/trpc/schemas
    expect(esmSchemas.PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(esmSchemas.PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(esmSchemas.PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(cjsSchemas.PAYMOS_FIAT_CURRENCIES).toHaveLength(45);

    // MEDIUM-5: webhook subpath exports errors & constants cleanly
    expect(typeof esmWebhooks.createPaymosWebhookHandler).toBe("function");
    expect(typeof cjsWebhooks.createPaymosWebhookHandler).toBe("function");
    expect(esmWebhooks.PAYMOS_WEBHOOK_SIGNATURE_HEADER).toBe("X-Webhook-Signature");
    expect(esmWebhooks.PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(esmWebhooks.PAYMOS_WEBHOOK_EVENT_SET.has("invoice.paid")).toBe(true);
    expect(typeof esmWebhooks.PaymosWebhookSignatureError).toBe("function");
    expect(typeof cjsWebhooks.PaymosWebhookPayloadError).toBe("function");

    expect(Object.keys(esmRoot).sort()).toEqual(Object.keys(cjsRoot).sort());
  });
});
