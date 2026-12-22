import { formatUsdcFromAtomic, type AppConfig } from "../config.ts";
import type {
  FetchLike,
  X402BazaarExtension,
  X402DiscoveryDocument,
  X402Extensions,
  X402PaymentPayload,
  X402PaymentRequirements,
  X402VerificationResult
} from "../types.ts";

export const SERVICE_NAME = "x402-solidity-sentinel";
export const SERVICE_VERSION = "1.0.0";
export const FULL_SCAN_PATH = "/v1/scan/full";
export const FULL_SCAN_DESCRIPTION =
  "Full line-by-line defensive Solidity static security analysis across 18 high-signal rules with root-cause diagnostics, remediation guidance, and 0-100 security score.";

export class PaymentReplayCache {
  private readonly seen = new Map<string, number>();
  private readonly ttlMs: number;

  constructor(ttlMs = 300_000) {
    this.ttlMs = ttlMs;
  }

  has(key: string, nowMs = Date.now()): boolean {
    this.prune(nowMs);
    const exp = this.seen.get(key);
    return typeof exp === "number" && exp > nowMs;
  }

  add(key: string, nowMs = Date.now()): void {
    this.prune(nowMs);
    this.seen.set(key, nowMs + this.ttlMs);
  }

  private prune(nowMs: number): void {
    for (const [k, exp] of this.seen.entries()) {
      if (exp <= nowMs) this.seen.delete(k);
    }
  }
}

const REQUEST_BODY_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: ["source"],
  properties: {
    source: {
      type: "string",
      minLength: 1,
      maxLength: 250000,
      description: "Solidity smart contract source code to analyze"
    },
    filename: {
      type: "string",
      maxLength: 128,
      description: "Optional filename label (e.g. Vault.sol)"
    },
    contractName: {
      type: "string",
      maxLength: 128,
      description: "Optional contract name filter within the source file"
    }
  },
  additionalProperties: false
};

const FULL_SCAN_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: [
    "endpoint",
    "filename",
    "securityScore",
    "grade",
    "summary",
    "findings",
    "analyzedAt",
    "paymentReceipt"
  ],
  properties: {
    endpoint: { type: "string" },
    filename: { type: "string" },
    pragmaVersion: { type: ["string", "null"] },
    contractsAnalyzed: { type: "array", items: { type: "string" } },
    linesAnalyzed: { type: "integer", minimum: 1 },
    rulesExecuted: { type: "integer", minimum: 15 },
    securityScore: { type: "integer", minimum: 0, maximum: 100 },
    grade: { type: "string", enum: ["A", "B", "C", "D", "F"] },
    summary: {
      type: "object",
      required: ["critical", "high", "medium", "low", "total"],
      properties: {
        critical: { type: "integer", minimum: 0 },
        high: { type: "integer", minimum: 0 },
        medium: { type: "integer", minimum: 0 },
        low: { type: "integer", minimum: 0 },
        total: { type: "integer", minimum: 0 }
      }
    },
    findings: {
      type: "array",
      items: {
        type: "object",
        required: ["ruleId", "title", "severity", "category", "line", "snippet", "rootCause", "remediation"],
        properties: {
          ruleId: { type: "string" },
          title: { type: "string" },
          severity: { type: "string", enum: ["critical", "high", "medium", "low"] },
          category: { type: "string" },
          swcId: { type: "string" },
          line: { type: "integer", minimum: 1 },
          endLine: { type: "integer", minimum: 1 },
          contractName: { type: "string" },
          functionName: { type: "string" },
          snippet: { type: "string" },
          rootCause: { type: "string" },
          remediation: { type: "string" }
        }
      }
    },
    analyzedAt: { type: "string", format: "date-time" },
    paymentReceipt: {
      type: "object",
      properties: {
        success: { type: "boolean" },
        network: { type: "string" },
        payer: { type: "string" },
        transaction: { type: "string" },
        settled: { type: "boolean" }
      }
    }
  }
};

export function buildBazaarExtension(): X402BazaarExtension {
  const exampleInputBody = {
    filename: "Vault.sol",
    source: "pragma solidity 0.8.24;\ncontract Vault { mapping(address => uint256) public balances; function withdraw(uint256 amt) external { (bool ok,) = msg.sender.call{value: amt}(\"\"); require(ok); balances[msg.sender] -= amt; } }"
  };

  const exampleOutput: Record<string, unknown> = {
    endpoint: FULL_SCAN_PATH,
    filename: "Vault.sol",
    pragmaVersion: "0.8.24",
    contractsAnalyzed: ["Vault"],
    linesAnalyzed: 2,
    rulesExecuted: 18,
    securityScore: 75,
    grade: "B",
    summary: { critical: 1, high: 0, medium: 0, low: 0, total: 1 },
    findings: [
      {
        ruleId: "SOL-002",
        title: "Reentrancy / Checks-Effects-Interactions (CEI) Violation",
        severity: "critical",
        category: "Reentrancy",
        swcId: "SWC-107",
        line: 2,
        contractName: "Vault",
        functionName: "withdraw",
        snippet: "contract Vault { ... }",
        rootCause: "External call precedes state write to 'balances' without nonReentrant protection.",
        remediation: "Follow Checks-Effects-Interactions and add OpenZeppelin ReentrancyGuard (nonReentrant)."
      }
    ],
    analyzedAt: "2026-12-22T00:00:00.000Z",
    paymentReceipt: {
      success: true,
      network: "eip155:8453",
      payer: "0x1111111111111111111111111111111111111111",
      transaction: "0x0000000000000000000000000000000000000000000000000000000000000001",
      settled: true
    }
  };

  return {
    info: {
      input: {
        type: "http",
        method: "POST",
        bodyType: "json",
        body: exampleInputBody
      },
      output: {
        type: "json",
        example: exampleOutput
      }
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: ["POST"] },
            bodyType: { type: "string", const: "json" },
            body: REQUEST_BODY_SCHEMA
          },
          required: ["type", "method", "bodyType", "body"]
        },
        output: {
          type: "object",
          properties: {
            type: { type: "string", const: "json" },
            example: FULL_SCAN_OUTPUT_SCHEMA
          },
          required: ["type", "example"]
        }
      },
      required: ["input", "output"]
    }
  };
}

export function buildPaymentRequirements(
  config: AppConfig,
  resourceUrl: string,
  priceAtomic = config.priceScanFullAtomic,
  description = FULL_SCAN_DESCRIPTION
): X402PaymentRequirements {
  return {
    scheme: "exact",
    network: config.network,
    maxAmountRequired: priceAtomic,
    resource: resourceUrl,
    description,
    mimeType: "application/json",
    payTo: config.payTo,
    maxTimeoutSeconds: 60,
    asset: config.asset,
    extra: {
      name: "USD Coin",
      version: "2",
      chainId: config.chainId,
      networkAlias: config.networkAlias,
      assetSymbol: config.assetSymbol,
      assetDecimals: config.assetDecimals
    }
  };
}

export function buildDiscoveryDocument(config: AppConfig, baseUrl = config.publicBaseUrl): X402DiscoveryDocument {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const fullScanUrl = `${normalizedBase}${FULL_SCAN_PATH}`;
  const fullScanReq = buildPaymentRequirements(
    config,
    fullScanUrl,
    config.priceScanFullAtomic,
    FULL_SCAN_DESCRIPTION
  );

  return {
    x402Version: 1,
    service: {
      name: SERVICE_NAME,
      version: SERVICE_VERSION,
      description: "KYC-free defensive Solidity static security analyzer API and MCP server with x402 Base USDC micropayments",
      ...(config.iconUrl ? { iconUrl: config.iconUrl } : {}),
      openapiUrl: `${normalizedBase}/openapi.json`,
      mcpEndpoint: `${normalizedBase}/mcp`,
      mcpServerCardUrl: `${normalizedBase}/.well-known/mcp/server-card.json`
    },
    payment: {
      scheme: "exact",
      payTo: config.payTo,
      network: config.network,
      networkAlias: config.networkAlias,
      chainId: config.chainId,
      asset: config.asset,
      assetSymbol: config.assetSymbol,
      assetDecimals: config.assetDecimals,
      facilitatorUrl: config.facilitatorUrl
    },
    resources: [
      {
        path: FULL_SCAN_PATH,
        method: "POST",
        priceAtomic: config.priceScanFullAtomic,
        priceUsdc: formatUsdcFromAtomic(config.priceScanFullAtomic),
        description: fullScanReq.description,
        accepts: [fullScanReq],
        extensions: { bazaar: buildBazaarExtension() }
      }
    ]
  };
}

export function build402Body(
  requirements: X402PaymentRequirements,
  error = "X-PAYMENT header is required",
  extensions?: X402Extensions
): {
  x402Version: number;
  error: string;
  resource: { url: string; description: string; mimeType: string };
  accepts: X402PaymentRequirements[];
  extensions?: X402Extensions;
} {
  return {
    x402Version: 1,
    error,
    resource: {
      url: requirements.resource,
      description: requirements.description,
      mimeType: requirements.mimeType
    },
    accepts: [requirements],
    ...(extensions ? { extensions } : {})
  };
}

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function decodeUtf8Base64(base64: string): string {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function encodeBase64Json(value: unknown): string {
  return encodeUtf8Base64(JSON.stringify(value));
}

export function parsePaymentHeader(rawHeader: string): { ok: true; payload: X402PaymentPayload } | { ok: false; error: string } {
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    return { ok: false, error: "Empty X-PAYMENT header" };
  }

  let parsed: unknown;
  try {
    const jsonText = trimmed.startsWith("{") ? trimmed : decodeUtf8Base64(trimmed);
    parsed = JSON.parse(jsonText);
  } catch {
    return { ok: false, error: "Malformed X-PAYMENT header: expected base64-encoded JSON" };
  }

  if (!parsed || typeof parsed !== "object") {
    return { ok: false, error: "Invalid X-PAYMENT payload object" };
  }

  const candidate = parsed as Record<string, unknown>;
  if (typeof candidate.scheme !== "string" || candidate.scheme !== "exact") {
    return { ok: false, error: `Unsupported payment scheme: ${String(candidate.scheme)}` };
  }
  if (typeof candidate.network !== "string" || !candidate.network) {
    return { ok: false, error: "Missing network in X-PAYMENT payload" };
  }
  if (!candidate.payload || typeof candidate.payload !== "object") {
    return { ok: false, error: "Missing signed payload object in X-PAYMENT" };
  }

  return {
    ok: true,
    payload: {
      x402Version: typeof candidate.x402Version === "number" ? candidate.x402Version : 1,
      scheme: candidate.scheme,
      network: candidate.network,
      payload: candidate.payload as Record<string, unknown>
    }
  };
}

function networksMatch(submitted: string, config: AppConfig): boolean {
  const norm = submitted.trim().toLowerCase();
  return norm === config.network.toLowerCase() || norm === config.networkAlias.toLowerCase();
}

async function fingerprintPayment(rawHeader: string, payload: X402PaymentPayload): Promise<string> {
  const auth = payload.payload.authorization as Record<string, unknown> | undefined;
  const nonce = typeof auth?.nonce === "string" ? auth.nonce : "";
  const sig = typeof payload.payload.signature === "string" ? payload.payload.signature : "";
  const basis = nonce || sig ? `${payload.network}:${nonce}:${sig}` : rawHeader;
  return sha256Hex(basis);
}

function buildFacilitatorHeaders(config: AppConfig): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json"
  };
  if (config.facilitatorAuthHeader) {
    headers.Authorization = config.facilitatorAuthHeader;
  }
  return headers;
}

export async function verifyAndSettlePayment(
  rawHeader: string,
  requirements: X402PaymentRequirements,
  config: AppConfig,
  options: { fetchFn?: FetchLike; replayCache?: PaymentReplayCache } = {}
): Promise<X402VerificationResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const replayCache = options.replayCache;

  const parsed = parsePaymentHeader(rawHeader);
  if (!parsed.ok) {
    return { ok: false, statusCode: 402, error: parsed.error };
  }

  const paymentPayload = parsed.payload;
  if (!networksMatch(paymentPayload.network, config)) {
    return {
      ok: false,
      statusCode: 402,
      error: `Invalid network "${paymentPayload.network}". Expected ${config.network} (${config.networkAlias})`
    };
  }

  const replayKey = await fingerprintPayment(rawHeader, paymentPayload);
  if (replayCache?.has(replayKey)) {
    return {
      ok: false,
      statusCode: 402,
      error: "Payment credential already used (replay detected)"
    };
  }

  const headers = buildFacilitatorHeaders(config);

  let verifyJson: { isValid?: boolean; invalidReason?: string; payer?: string };
  try {
    const verifyRes = await fetchFn(`${config.facilitatorUrl}/verify`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        x402Version: 1,
        paymentPayload,
        paymentRequirements: requirements
      }),
      signal: AbortSignal.timeout(config.upstreamTimeoutMs)
    });

    if (!verifyRes.ok) {
      return {
        ok: false,
        statusCode: 402,
        error: `Facilitator verification rejected (HTTP ${verifyRes.status})`
      };
    }

    verifyJson = (await verifyRes.json()) as { isValid?: boolean; invalidReason?: string; payer?: string };
  } catch (err) {
    return {
      ok: false,
      statusCode: 503,
      error: `x402 Facilitator unreachable: ${err instanceof Error ? err.message : String(err)}`
    };
  }

  if (!verifyJson.isValid) {
    return {
      ok: false,
      statusCode: 402,
      error: verifyJson.invalidReason || "Payment signature verification failed"
    };
  }

  let txHash: string | undefined;
  let settled = false;
  let payer = verifyJson.payer;

  if (config.autoSettle) {
    try {
      const settleRes = await fetchFn(`${config.facilitatorUrl}/settle`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          x402Version: 1,
          paymentPayload,
          paymentRequirements: requirements
        }),
        signal: AbortSignal.timeout(config.upstreamTimeoutMs)
      });

      if (!settleRes.ok) {
        return {
          ok: false,
          statusCode: 402,
          error: `Facilitator settlement failed (HTTP ${settleRes.status})`
        };
      }

      const settleJson = (await settleRes.json()) as {
        success?: boolean;
        errorReason?: string;
        transaction?: string;
        txHash?: string;
        payer?: string;
      };

      if (settleJson.success === false) {
        return {
          ok: false,
          statusCode: 402,
          error: settleJson.errorReason || "On-chain payment settlement rejected"
        };
      }

      settled = true;
      txHash = settleJson.transaction || settleJson.txHash;
      payer = settleJson.payer || payer;
    } catch (err) {
      return {
        ok: false,
        statusCode: 503,
        error: `x402 Facilitator settlement error: ${err instanceof Error ? err.message : String(err)}`
      };
    }
  }

  replayCache?.add(replayKey);

  return {
    ok: true,
    statusCode: 200,
    payer,
    txHash,
    network: config.network,
    settled
  };
}
