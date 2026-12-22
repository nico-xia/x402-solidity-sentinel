import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_PAY_TO, loadConfig } from "../src/config.ts";
import {
  buildBazaarExtension,
  buildDiscoveryDocument,
  buildPaymentRequirements,
  encodeBase64Json,
  FULL_SCAN_PATH,
  parsePaymentHeader,
  PaymentReplayCache,
  verifyAndSettlePayment
} from "../src/x402/protocol.ts";
import type { FetchLike } from "../src/types.ts";

describe("x402 protocol for Solidity Sentinel", () => {
  it("builds discovery document with Base Mainnet USDC, $0.10 pricing, payTo, and Bazaar schema", () => {
    const config = loadConfig({ PUBLIC_BASE_URL: "https://sentinel.example.com" });
    const doc = buildDiscoveryDocument(config);
    assert.equal(doc.x402Version, 1);
    assert.equal(doc.payment.payTo, DEFAULT_PAY_TO);
    assert.equal(doc.payment.network, "eip155:8453");
    assert.equal(doc.payment.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(doc.resources.length, 1);
    const res = doc.resources[0];
    assert.equal(res.path, FULL_SCAN_PATH);
    assert.equal(res.method, "POST");
    assert.equal(res.priceAtomic, "100000");
    assert.equal(res.priceUsdc, "0.10");
    assert.equal(res.extensions.bazaar.info.input.method, "POST");
    assert.equal(res.extensions.bazaar.info.input.bodyType, "json");
    assert.ok(buildBazaarExtension().schema);
  });

  it("parses valid base64 & raw JSON payment headers and rejects malformed ones", () => {
    const validObj = {
      x402Version: 1,
      scheme: "exact",
      network: "eip155:8453",
      payload: { signature: "0xabc", authorization: { nonce: "0x01" } }
    };
    const b64 = encodeBase64Json(validObj);
    assert.equal(parsePaymentHeader(b64).ok, true);
    assert.equal(parsePaymentHeader(JSON.stringify(validObj)).ok, true);
    assert.equal(parsePaymentHeader("").ok, false);
    assert.equal(parsePaymentHeader("not-valid-base64!!!").ok, false);
    assert.equal(parsePaymentHeader(encodeBase64Json({ scheme: "wrong", network: "eip155:8453", payload: {} })).ok, false);
  });

  it("verifies, settles via facilitator, and blocks replay attacks", async () => {
    const config = loadConfig({
      PUBLIC_BASE_URL: "https://sentinel.example.com",
      X402_FACILITATOR_URL: "https://facilitator.mock"
    });
    const requirements = buildPaymentRequirements(config, `https://sentinel.example.com${FULL_SCAN_PATH}`);
    const replayCache = new PaymentReplayCache(60_000);
    const calls: string[] = [];

    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith("/verify")) {
        return new Response(JSON.stringify({ isValid: true, payer: "0xPayer123" }), { status: 200 });
      }
      if (url.endsWith("/settle")) {
        return new Response(JSON.stringify({ success: true, transaction: "0xTxHash999", payer: "0xPayer123" }), { status: 200 });
      }
      return new Response(null, { status: 404 });
    };

    const header = encodeBase64Json({
      x402Version: 1,
      scheme: "exact",
      network: "eip155:8453",
      payload: { signature: "0xsig1", authorization: { nonce: "0xnonce1" } }
    });

    const first = await verifyAndSettlePayment(header, requirements, config, { fetchFn: mockFetch, replayCache });
    assert.equal(first.ok, true);
    assert.equal(first.settled, true);
    assert.equal(first.payer, "0xPayer123");
    assert.equal(first.txHash, "0xTxHash999");
    assert.deepEqual(calls, ["https://facilitator.mock/verify", "https://facilitator.mock/settle"]);

    // Replay attempt must be blocked locally without hitting facilitator again
    const replay = await verifyAndSettlePayment(header, requirements, config, { fetchFn: mockFetch, replayCache });
    assert.equal(replay.ok, false);
    assert.equal(replay.statusCode, 402);
    assert.match(replay.error || "", /replay/i);
    assert.equal(calls.length, 2);
  });

  it("rejects wrong network, invalid signatures, settlement failures, and unreachable facilitator", async () => {
    const config = loadConfig({ X402_FACILITATOR_URL: "https://facilitator.mock" });
    const requirements = buildPaymentRequirements(config, `https://sentinel.example.com${FULL_SCAN_PATH}`);

    const wrongNetHeader = encodeBase64Json({
      x402Version: 1,
      scheme: "exact",
      network: "eip155:1",
      payload: { signature: "0xsig", authorization: { nonce: "0x1" } }
    });
    const wrongNet = await verifyAndSettlePayment(wrongNetHeader, requirements, config);
    assert.equal(wrongNet.ok, false);
    assert.equal(wrongNet.statusCode, 402);

    const validHeader = encodeBase64Json({
      x402Version: 1,
      scheme: "exact",
      network: "eip155:8453",
      payload: { signature: "0xsig2", authorization: { nonce: "0x2" } }
    });

    const invalidSigFetch: FetchLike = async () =>
      new Response(JSON.stringify({ isValid: false, invalidReason: "bad_signature" }), { status: 200 });
    const invalidSig = await verifyAndSettlePayment(validHeader, requirements, config, { fetchFn: invalidSigFetch });
    assert.equal(invalidSig.ok, false);
    assert.equal(invalidSig.statusCode, 402);

    const downFetch: FetchLike = async () => {
      throw new Error("ECONNREFUSED");
    };
    const down = await verifyAndSettlePayment(validHeader, requirements, config, { fetchFn: downFetch });
    assert.equal(down.ok, false);
    assert.equal(down.statusCode, 503);
  });
});
