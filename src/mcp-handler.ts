import type { AppConfig } from "./config.ts";
import {
  analyzeSolidityFull,
  analyzeSolidityPreview,
  listRuleMetadata,
  validateScanInput
} from "./engine/analyzer.ts";
import type { FetchLike } from "./types.ts";
import {
  build402Body,
  buildBazaarExtension,
  buildDiscoveryDocument,
  buildPaymentRequirements,
  FULL_SCAN_DESCRIPTION,
  FULL_SCAN_PATH,
  PaymentReplayCache,
  SERVICE_NAME,
  SERVICE_VERSION,
  verifyAndSettlePayment
} from "./x402/protocol.ts";

export const MCP_PROTOCOL_VERSION = "2025-03-26";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "solidity_scan_preview",
    description: "Free defensive Solidity static scan preview returning 0-100 security score, severity counts, and top 1 sample finding.",
    inputSchema: {
      type: "object",
      required: ["source"],
      properties: {
        source: { type: "string", description: "Solidity contract source code" },
        filename: { type: "string", description: "Optional filename label (e.g. Vault.sol)" },
        contractName: { type: "string", description: "Optional contract name filter" }
      }
    }
  },
  {
    name: "solidity_scan_full",
    description: "Full line-by-line defensive Solidity security report across 18 rules with remediation guidance. Requires a valid $0.10 Base USDC x402 payment header.",
    inputSchema: {
      type: "object",
      required: ["source"],
      properties: {
        source: { type: "string", description: "Solidity contract source code" },
        filename: { type: "string", description: "Optional filename label (e.g. Vault.sol)" },
        contractName: { type: "string", description: "Optional contract name filter" },
        x_payment: { type: "string", description: "Base64-encoded x402 X-PAYMENT payload ($0.10 Base USDC)" }
      }
    }
  },
  {
    name: "solidity_sentinel_rules",
    description: "List all built-in defensive Solidity static analysis rules, severities, categories, and SWC references.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "solidity_sentinel_x402_info",
    description: "Get x402 Base USDC payment discovery metadata, payTo address, Bazaar schemas, and endpoint pricing.",
    inputSchema: { type: "object", properties: {} }
  }
];

export function buildMcpServerCard(config: AppConfig, baseUrl = config.publicBaseUrl): Record<string, unknown> {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  return {
    serverInfo: {
      name: SERVICE_NAME,
      version: SERVICE_VERSION,
      title: "x402 Solidity Sentinel",
      description: "KYC-free defensive Solidity static security analyzer API and MCP server with x402 Base USDC micropayments"
    },
    protocolVersion: MCP_PROTOCOL_VERSION,
    transport: {
      type: "streamable-http",
      endpoint: `${normalizedBase}/mcp`
    },
    capabilities: {
      tools: { listChanged: false }
    },
    tools: MCP_TOOLS,
    authentication: {
      required: false,
      x402: {
        discovery: `${normalizedBase}/.well-known/x402`,
        network: config.network,
        asset: config.asset,
        payTo: config.payTo
      }
    },
    documentation: `${normalizedBase}/openapi.json`
  };
}

export interface McpHandlerDeps {
  config: AppConfig;
  replayCache?: PaymentReplayCache;
  fetchFn?: FetchLike;
}

export function createMcpHandler(deps: McpHandlerDeps): {
  handlePayload: (payload: unknown, baseUrl?: string) => Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
} {
  const { config, fetchFn } = deps;
  const replayCache = deps.replayCache ?? new PaymentReplayCache();

  async function handleToolCall(
    name: string,
    args: Record<string, unknown>,
    baseUrl: string
  ): Promise<unknown> {
    const normalizedBase = baseUrl.replace(/\/+$/, "");

    if (name === "solidity_sentinel_rules") {
      const rules = listRuleMetadata();
      return { content: [{ type: "text", text: JSON.stringify({ count: rules.length, rules }, null, 2) }] };
    }

    if (name === "solidity_sentinel_x402_info") {
      const doc = buildDiscoveryDocument(config, normalizedBase);
      return { content: [{ type: "text", text: JSON.stringify(doc, null, 2) }] };
    }

    if (name === "solidity_scan_preview") {
      const validated = validateScanInput(args);
      if (!validated.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: validated.error }, null, 2) }]
        };
      }
      const preview = analyzeSolidityPreview(validated.value);
      return { content: [{ type: "text", text: JSON.stringify(preview, null, 2) }] };
    }

    if (name === "solidity_scan_full") {
      const requirements = buildPaymentRequirements(
        config,
        `${normalizedBase}${FULL_SCAN_PATH}`,
        config.priceScanFullAtomic,
        FULL_SCAN_DESCRIPTION
      );
      const extensions = { bazaar: buildBazaarExtension() };

      const xPayment = typeof args.x_payment === "string" ? args.x_payment : "";
      if (!xPayment) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({ status: 402, ...build402Body(requirements, "X-PAYMENT header is required", extensions) }, null, 2)
            }
          ]
        };
      }

      const validated = validateScanInput(args);
      if (!validated.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ status: 400, error: validated.error }, null, 2) }]
        };
      }

      const verification = await verifyAndSettlePayment(xPayment, requirements, config, {
        fetchFn,
        replayCache
      });
      if (!verification.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify(
                { status: verification.statusCode, ...build402Body(requirements, verification.error, extensions) },
                null,
                2
              )
            }
          ]
        };
      }

      const report = analyzeSolidityFull(validated.value);
      const receipt = {
        success: true,
        network: verification.network || config.network,
        payer: verification.payer,
        transaction: verification.txHash,
        settled: Boolean(verification.settled)
      };
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ endpoint: FULL_SCAN_PATH, ...report, paymentReceipt: receipt }, null, 2)
          }
        ]
      };
    }

    throw new Error(`Unknown tool: ${name}`);
  }

  async function handleSingle(raw: unknown, baseUrl: string): Promise<JsonRpcResponse | null> {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
    }

    const req = raw as JsonRpcRequest;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string" || !req.method) {
      return {
        jsonrpc: "2.0",
        id: req.id ?? null,
        error: { code: -32600, message: "Invalid Request: expected jsonrpc 2.0 and method" }
      };
    }

    const isNotification = req.id === undefined || req.method.startsWith("notifications/");
    if (req.method === "notifications/initialized" || (isNotification && req.id === undefined)) {
      return null;
    }

    const id = req.id ?? null;
    try {
      if (req.method === "initialize") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: SERVICE_NAME, version: SERVICE_VERSION }
          }
        };
      }

      if (req.method === "ping") {
        return { jsonrpc: "2.0", id, result: {} };
      }

      if (req.method === "tools/list") {
        return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
      }

      if (req.method === "tools/call") {
        const params = req.params ?? {};
        const name = typeof params.name === "string" ? params.name : "";
        const args = (params.arguments && typeof params.arguments === "object"
          ? params.arguments
          : {}) as Record<string, unknown>;
        const result = await handleToolCall(name, args, baseUrl);
        return { jsonrpc: "2.0", id, result };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${req.method}` }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32000,
          message: err instanceof Error ? err.message : String(err)
        }
      };
    }
  }

  async function handlePayload(
    payload: unknown,
    baseUrl = config.publicBaseUrl
  ): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: empty batch" } };
      }
      const responses: JsonRpcResponse[] = [];
      for (const item of payload) {
        const res = await handleSingle(item, baseUrl);
        if (res) responses.push(res);
      }
      return responses.length > 0 ? responses : null;
    }
    return handleSingle(payload, baseUrl);
  }

  return { handlePayload };
}
