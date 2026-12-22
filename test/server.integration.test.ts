import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import http from "node:http";
import { DEFAULT_PAY_TO, loadConfig } from "../src/config.ts";
import { createSentinelServer } from "../src/server.ts";
import { encodeBase64Json, PaymentReplayCache } from "../src/x402/protocol.ts";
import type { FetchLike } from "../src/types.ts";

const VULNERABLE_SAMPLE = [
  "pragma solidity ^0.8.20;",
  "contract DemoVault {",
  "  mapping(address => uint256) public balances;",
  "  function withdraw(uint256 amt) external {",
  "    (bool ok, ) = msg.sender.call{value: amt}(\"\");",
  "    require(ok);",
  "    balances[msg.sender] -= amt;",
  "  }",
  "  function setFee(uint256 f) external {",
  "    require(tx.origin != address(0));",
  "  }",
  "}"
].join("\n");

describe("HTTP server integration (x402 + OpenAPI + MCP + Scan endpoints)", () => {
  let server: http.Server;
  let baseUrl: string;
  let facilitatorCalls = 0;

  before(async () => {
    const mockFetch: FetchLike = async (input) => {
      facilitatorCalls++;
      const url = String(input);
      if (url.endsWith("/verify")) {
        return new Response(JSON.stringify({ isValid: true, payer: "0xBuyer001" }), { status: 200 });
      }
      if (url.endsWith("/settle")) {
        return new Response(JSON.stringify({ success: true, transaction: "0xSettlementHash", payer: "0xBuyer001" }), { status: 200 });
      }
      return new Response(null, { status: 404 });
    };

    const config = loadConfig({
      X402_FACILITATOR_URL: "https://facilitator.test"
    });
    server = createSentinelServer({
      config,
      fetchFn: mockFetch,
      replayCache: new PaymentReplayCache(60_000)
    });
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("serves /health, /.well-known/x402, /openapi.json, and /.well-known/mcp/server-card.json", async () => {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as { status: string; rulesCount: number; x402: { payTo: string } };
    assert.equal(health.status, "ok");
    assert.equal(health.rulesCount, 18);
    assert.equal(health.x402.payTo, DEFAULT_PAY_TO);

    const x402Res = await fetch(`${baseUrl}/.well-known/x402`);
    assert.equal(x402Res.status, 200);
    const x402 = (await x402Res.json()) as { resources: { path: string; priceAtomic: string }[] };
    assert.equal(x402.resources[0].path, "/v1/scan/full");
    assert.equal(x402.resources[0].priceAtomic, "100000");

    const oaRes = await fetch(`${baseUrl}/openapi.json`);
    assert.equal(oaRes.status, 200);
    const oa = (await oaRes.json()) as { openapi: string; paths: Record<string, unknown> };
    assert.equal(oa.openapi, "3.1.0");
    assert.ok(oa.paths["/v1/scan/preview"]);
    assert.ok(oa.paths["/v1/scan/full"]);
    assert.ok(oa.paths["/mcp"]);

    const cardRes = await fetch(`${baseUrl}/.well-known/mcp/server-card.json`);
    assert.equal(cardRes.status, 200);
    const card = (await cardRes.json()) as { transport: { endpoint: string }; tools: unknown[] };
    assert.equal(card.transport.endpoint, `${baseUrl}/mcp`);
    assert.equal(card.tools.length, 4);
  });

  it("serves free POST /v1/scan/preview with score, summary, and top 1 sample finding", async () => {
    const res = await fetch(`${baseUrl}/v1/scan/preview`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: VULNERABLE_SAMPLE, filename: "DemoVault.sol" })
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      securityScore: number;
      summary: { total: number };
      sampleFinding: { ruleId: string; redacted: boolean } | null;
      redactedFindingsCount: number;
      upgrade: { priceUsdc: string };
    };
    assert.ok(body.securityScore < 100);
    assert.ok(body.summary.total >= 3);
    assert.equal(body.sampleFinding?.redacted, true);
    assert.equal(body.redactedFindingsCount, body.summary.total - 1);
    assert.equal(body.upgrade.priceUsdc, "0.10");
  });

  it("enforces x402 402 -> verify/settle 200 -> replay block on POST /v1/scan/full", async () => {
    // 1. Missing X-PAYMENT -> 402 with PAYMENT-REQUIRED header & Bazaar extension
    const unpaidRes = await fetch(`${baseUrl}/v1/scan/full`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: VULNERABLE_SAMPLE })
    });
    assert.equal(unpaidRes.status, 402);
    assert.ok(unpaidRes.headers.get("payment-required"));
    const body402 = (await unpaidRes.json()) as { accepts: { payTo: string; maxAmountRequired: string }[]; extensions: { bazaar: unknown } };
    assert.equal(body402.accepts[0].payTo, DEFAULT_PAY_TO);
    assert.equal(body402.accepts[0].maxAmountRequired, "100000");
    assert.ok(body402.extensions.bazaar);

    // 2. Malformed body with X-PAYMENT -> 400 and does NOT charge facilitator
    const callsBeforeBadBody = facilitatorCalls;
    const paymentHeader = encodeBase64Json({
      x402Version: 1,
      scheme: "exact",
      network: "eip155:8453",
      payload: { signature: "0xsig-full-1", authorization: { nonce: "0xnonce-full-1" } }
    });
    const badBodyRes = await fetch(`${baseUrl}/v1/scan/full`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-PAYMENT": paymentHeader },
      body: JSON.stringify({ source: "" })
    });
    assert.equal(badBodyRes.status, 400);
    assert.equal(facilitatorCalls, callsBeforeBadBody);

    // 3. Valid X-PAYMENT + valid Solidity source -> 200 + X-PAYMENT-RESPONSE + full findings
    const paidRes = await fetch(`${baseUrl}/v1/scan/full`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-PAYMENT": paymentHeader },
      body: JSON.stringify({ source: VULNERABLE_SAMPLE, filename: "DemoVault.sol" })
    });
    assert.equal(paidRes.status, 200);
    assert.ok(paidRes.headers.get("x-payment-response"));
    const fullBody = (await paidRes.json()) as {
      findings: { ruleId: string; remediation: string }[];
      paymentReceipt: { settled: boolean; transaction: string };
    };
    assert.ok(fullBody.findings.length >= 3);
    assert.ok(fullBody.findings.every((f) => f.remediation.length > 10));
    assert.equal(fullBody.paymentReceipt.settled, true);
    assert.equal(fullBody.paymentReceipt.transaction, "0xSettlementHash");

    // 4. Reusing same X-PAYMENT -> 402 replay detected
    const replayRes = await fetch(`${baseUrl}/v1/scan/full`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-PAYMENT": paymentHeader },
      body: JSON.stringify({ source: VULNERABLE_SAMPLE })
    });
    assert.equal(replayRes.status, 402);
  });

  it("handles Streamable HTTP POST /mcp lifecycle and tools", async () => {
    const initRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
    });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.headers.get("mcp-protocol-version"), "2025-03-26");

    const notifRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })
    });
    assert.equal(notifRes.status, 202);

    const listRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    });
    const listJson = (await listRes.json()) as { result: { tools: { name: string }[] } };
    assert.equal(listJson.result.tools.length, 4);

    const previewCall = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "solidity_scan_preview", arguments: { source: VULNERABLE_SAMPLE } }
      })
    });
    const previewRpc = (await previewCall.json()) as { result: { content: { text: string }[] } };
    const parsedPreview = JSON.parse(previewRpc.result.content[0].text) as { securityScore: number };
    assert.ok(parsedPreview.securityScore < 100);

    const unpaidFullCall = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "solidity_scan_full", arguments: { source: VULNERABLE_SAMPLE } }
      })
    });
    const unpaidFullRpc = (await unpaidFullCall.json()) as { result: { isError: boolean; content: { text: string }[] } };
    assert.equal(unpaidFullRpc.result.isError, true);
    assert.equal(JSON.parse(unpaidFullRpc.result.content[0].text).status, 402);
  });
});
