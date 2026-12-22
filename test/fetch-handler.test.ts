import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.ts";
import vercelEntry, { GET as vercelGet, POST as vercelPost, OPTIONS as vercelOptions } from "../api/index.ts";

describe("Cloudflare Workers & Vercel Web Fetch entrypoints", () => {
  it("Cloudflare Worker handles GET /health, POST /v1/scan/preview, and 402 on POST /v1/scan/full", async () => {
    const env = {
      PAY_TO_ADDRESS: "0x681fe2a52ecee7291c06fc95ee4a0a6dbf625cbc",
      PRICE_SCAN_FULL_USDC_ATOMIC: "100000"
    };

    const healthRes = await worker.fetch(new Request("https://sentinel.workers.dev/health"), env);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as { service: string; rulesCount: number };
    assert.equal(health.service, "x402-solidity-sentinel");
    assert.equal(health.rulesCount, 18);

    const previewRes = await worker.fetch(
      new Request("https://sentinel.workers.dev/v1/scan/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: "pragma solidity 0.8.24; contract Clean {}" })
      }),
      env
    );
    assert.equal(previewRes.status, 200);
    const preview = (await previewRes.json()) as { securityScore: number; grade: string };
    assert.equal(preview.securityScore, 100);
    assert.equal(preview.grade, "A");

    const full402Res = await worker.fetch(
      new Request("https://sentinel.workers.dev/v1/scan/full", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: "pragma solidity 0.8.24; contract Clean {}" })
      }),
      env
    );
    assert.equal(full402Res.status, 402);
    assert.ok(full402Res.headers.get("payment-required"));
  });

  it("Vercel api/index.ts exports GET, POST, OPTIONS, and default.fetch", async () => {
    const optRes = await vercelOptions(new Request("https://sentinel.vercel.app/v1/scan/full", { method: "OPTIONS" }));
    assert.equal(optRes.status, 204);

    const oaRes = await vercelGet(new Request("https://sentinel.vercel.app/openapi.json"));
    assert.equal(oaRes.status, 200);
    const oa = (await oaRes.json()) as { servers: { url: string }[] };
    assert.equal(oa.servers[0].url, "https://sentinel.vercel.app");

    const mcpRes = await vercelPost(
      new Request("https://sentinel.vercel.app/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" })
      })
    );
    assert.equal(mcpRes.status, 200);
    const mcpJson = (await mcpRes.json()) as { id: number; result: Record<string, unknown> };
    assert.equal(mcpJson.id, 9);

    const defRes = await vercelEntry.fetch(new Request("https://sentinel.vercel.app/.well-known/x402"));
    assert.equal(defRes.status, 200);
  });
});
