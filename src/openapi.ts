import { formatUsdcFromAtomic, type AppConfig } from "./config.ts";
import {
  buildBazaarExtension,
  FULL_SCAN_DESCRIPTION,
  FULL_SCAN_PATH,
  SERVICE_NAME,
  SERVICE_VERSION
} from "./x402/protocol.ts";

const X402_HEADER_PARAMS = [
  {
    name: "X-PAYMENT",
    in: "header",
    required: false,
    description: "Base64-encoded x402 payment payload authorizing Base USDC transfer.",
    schema: { type: "string" }
  },
  {
    name: "PAYMENT-SIGNATURE",
    in: "header",
    required: false,
    description: "Alternative header carrying a Base64-encoded x402 payment payload.",
    schema: { type: "string" }
  }
];

export function buildOpenApiDocument(config: AppConfig, baseUrl = config.publicBaseUrl): Record<string, unknown> {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const fullScanUsdc = formatUsdcFromAtomic(config.priceScanFullAtomic);
  const fullScanBazaar = buildBazaarExtension();

  return {
    openapi: "3.1.0",
    info: {
      title: "x402 Solidity Sentinel API",
      version: SERVICE_VERSION,
      description: "KYC-free defensive Solidity static security analyzer with 18 high-signal rules, x402 Base USDC micropayments, and Streamable HTTP MCP.",
      license: {
        name: "MIT",
        url: "https://opensource.org/licenses/MIT"
      },
      "x-service-name": SERVICE_NAME
    },
    servers: [
      {
        url: normalizedBase,
        description: "Active deployment server"
      }
    ],
    tags: [
      { name: "Discovery", description: "Health, x402 payment discovery, OpenAPI, and MCP server card" },
      { name: "Security Scan", description: "Defensive Solidity static analysis endpoints (free preview & x402 full report)" },
      { name: "MCP", description: "Streamable HTTP Model Context Protocol JSON-RPC 2.0 endpoint" }
    ],
    paths: {
      "/health": {
        get: {
          tags: ["Discovery"],
          operationId: "getHealth",
          summary: "Service health, ruleset count, and x402 configuration",
          responses: {
            "200": {
              description: "Service is healthy",
              content: {
                "application/json": {
                  schema: { type: "object" }
                }
              }
            }
          }
        }
      },
      "/.well-known/x402": {
        get: {
          tags: ["Discovery"],
          operationId: "getX402Discovery",
          summary: "x402 payment discovery document with Bazaar extension schemas",
          responses: {
            "200": {
              description: "x402 discovery metadata",
              content: {
                "application/json": {
                  schema: { type: "object" }
                }
              }
            }
          }
        }
      },
      "/openapi.json": {
        get: {
          tags: ["Discovery"],
          operationId: "getOpenApiSpec",
          summary: "OpenAPI 3.1.0 machine-readable specification",
          responses: {
            "200": {
              description: "OpenAPI specification JSON",
              content: {
                "application/json": {
                  schema: { type: "object" }
                }
              }
            }
          }
        }
      },
      "/.well-known/mcp/server-card.json": {
        get: {
          tags: ["Discovery", "MCP"],
          operationId: "getMcpServerCard",
          summary: "MCP Server Card for Streamable HTTP client auto-discovery",
          responses: {
            "200": {
              description: "MCP Server Card JSON",
              content: {
                "application/json": {
                  schema: { type: "object" }
                }
              }
            }
          }
        }
      },
      "/v1/scan/preview": {
        post: {
          tags: ["Security Scan"],
          operationId: "scanSolidityPreview",
          summary: "Free defensive Solidity scan preview (security score, severity summary, top 1 sample finding)",
          description: "Analyzes Solidity source code across 18 defensive rules and returns the 0-100 security score, severity counts, and top 1 sample finding without requiring payment.",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ScanRequest" }
              }
            }
          },
          responses: {
            "200": {
              description: "Preview scan summary and top 1 sample finding",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/PreviewScanResponse" }
                }
              }
            },
            "400": {
              description: "Invalid or missing Solidity source payload"
            }
          }
        }
      },
      [FULL_SCAN_PATH]: {
        post: {
          tags: ["Security Scan"],
          operationId: "scanSolidityFull",
          summary: `Full line-by-line Solidity security report & defensive fixes ($${fullScanUsdc} USDC via x402)`,
          description: FULL_SCAN_DESCRIPTION,
          "x-payment-info": {
            protocol: "x402",
            scheme: "exact",
            network: config.network,
            asset: config.asset,
            payTo: config.payTo,
            priceAtomic: config.priceScanFullAtomic,
            priceUsdc: fullScanUsdc
          },
          parameters: [...X402_HEADER_PARAMS],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ScanRequest" },
                example: fullScanBazaar.info.input.body
              }
            }
          },
          responses: {
            "200": {
              description: "Complete line-by-line vulnerability report, defensive fixes, and x402 settlement receipt",
              headers: {
                "X-PAYMENT-RESPONSE": {
                  description: "Base64-encoded JSON settlement receipt",
                  schema: { type: "string" }
                }
              },
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/FullScanResponse" },
                  example: fullScanBazaar.info.output.example
                }
              }
            },
            "402": {
              description: "Payment Required - x402 Base USDC payment requirements with Bazaar extension metadata",
              headers: {
                "PAYMENT-REQUIRED": {
                  description: "Base64-encoded x402 payment requirements JSON",
                  schema: { type: "string" }
                }
              },
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/X402PaymentRequired" }
                }
              }
            },
            "400": {
              description: "Invalid or missing Solidity source payload"
            }
          }
        }
      },
      "/mcp": {
        post: {
          tags: ["MCP"],
          operationId: "postMcpJsonRpc",
          summary: "Streamable HTTP MCP JSON-RPC 2.0 endpoint",
          description: "Handles MCP JSON-RPC 2.0 requests (initialize, ping, tools/list, tools/call) over Streamable HTTP.",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/JsonRpcRequest" }
              }
            }
          },
          responses: {
            "200": {
              description: "JSON-RPC 2.0 response payload",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/JsonRpcResponse" }
                }
              }
            },
            "202": {
              description: "Accepted JSON-RPC notification with no response body"
            },
            "400": {
              description: "Malformed JSON-RPC request body"
            }
          }
        }
      }
    },
    components: {
      securitySchemes: {
        x402Payment: {
          type: "apiKey",
          in: "header",
          name: "X-PAYMENT",
          description: "Base64-encoded x402 Base USDC payment authorization"
        }
      },
      schemas: {
        ScanRequest: {
          type: "object",
          required: ["source"],
          properties: {
            source: { type: "string", minLength: 1, maxLength: 250000 },
            filename: { type: "string", maxLength: 128 },
            contractName: { type: "string", maxLength: 128 }
          }
        },
        SeveritySummary: {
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
        VulnerabilityFinding: {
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
        },
        PreviewScanResponse: {
          type: "object",
          required: ["filename", "securityScore", "grade", "summary", "sampleFinding", "redactedFindingsCount", "analyzedAt"],
          properties: {
            filename: { type: "string" },
            pragmaVersion: { type: ["string", "null"] },
            contractsAnalyzed: { type: "array", items: { type: "string" } },
            linesAnalyzed: { type: "integer" },
            rulesExecuted: { type: "integer" },
            securityScore: { type: "integer", minimum: 0, maximum: 100 },
            grade: { type: "string", enum: ["A", "B", "C", "D", "F"] },
            summary: { $ref: "#/components/schemas/SeveritySummary" },
            sampleFinding: { type: ["object", "null"] },
            redactedFindingsCount: { type: "integer", minimum: 0 },
            analyzedAt: { type: "string", format: "date-time" },
            upgrade: { type: "object" }
          }
        },
        PaymentReceipt: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            network: { type: "string" },
            payer: { type: "string" },
            transaction: { type: "string" },
            settled: { type: "boolean" }
          }
        },
        FullScanResponse: {
          type: "object",
          required: ["endpoint", "filename", "securityScore", "grade", "summary", "findings", "analyzedAt", "paymentReceipt"],
          properties: {
            endpoint: { type: "string" },
            filename: { type: "string" },
            pragmaVersion: { type: ["string", "null"] },
            contractsAnalyzed: { type: "array", items: { type: "string" } },
            linesAnalyzed: { type: "integer" },
            rulesExecuted: { type: "integer" },
            securityScore: { type: "integer", minimum: 0, maximum: 100 },
            grade: { type: "string", enum: ["A", "B", "C", "D", "F"] },
            summary: { $ref: "#/components/schemas/SeveritySummary" },
            findings: {
              type: "array",
              items: { $ref: "#/components/schemas/VulnerabilityFinding" }
            },
            analyzedAt: { type: "string", format: "date-time" },
            paymentReceipt: { $ref: "#/components/schemas/PaymentReceipt" }
          }
        },
        X402PaymentRequirements: {
          type: "object",
          required: ["scheme", "network", "maxAmountRequired", "resource", "description", "mimeType", "payTo", "asset"],
          properties: {
            scheme: { type: "string", const: "exact" },
            network: { type: "string" },
            maxAmountRequired: { type: "string" },
            resource: { type: "string", format: "uri" },
            description: { type: "string" },
            mimeType: { type: "string" },
            payTo: { type: "string" },
            maxTimeoutSeconds: { type: "integer" },
            asset: { type: "string" },
            extra: { type: "object" }
          }
        },
        X402PaymentRequired: {
          type: "object",
          required: ["x402Version", "error", "accepts", "extensions"],
          properties: {
            x402Version: { type: "integer" },
            error: { type: "string" },
            resource: {
              type: "object",
              properties: {
                url: { type: "string", format: "uri" },
                description: { type: "string" },
                mimeType: { type: "string" }
              }
            },
            accepts: {
              type: "array",
              items: { $ref: "#/components/schemas/X402PaymentRequirements" }
            },
            extensions: {
              type: "object",
              properties: {
                bazaar: {
                  type: "object",
                  properties: {
                    info: { type: "object" },
                    schema: { type: "object" }
                  }
                }
              }
            }
          }
        },
        JsonRpcRequest: {
          type: "object",
          required: ["jsonrpc", "method"],
          properties: {
            jsonrpc: { type: "string", const: "2.0" },
            id: { type: ["string", "number", "null"] },
            method: { type: "string" },
            params: { type: "object" }
          }
        },
        JsonRpcResponse: {
          type: "object",
          required: ["jsonrpc", "id"],
          properties: {
            jsonrpc: { type: "string", const: "2.0" },
            id: { type: ["string", "number", "null"] },
            result: { type: "object" },
            error: {
              type: "object",
              properties: {
                code: { type: "integer" },
                message: { type: "string" }
              }
            }
          }
        }
      }
    }
  };
}
