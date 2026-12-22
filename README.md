# x402 Solidity Sentinel

KYC-free, **x402-monetized** defensive Solidity static security analyzer API and MCP server. Built with **zero runtime dependencies** on the standard Web Fetch API so the exact same codebase runs on **Node.js 24**, **Cloudflare Workers**, **Vercel**, and **Docker**.

- **Pay-per-scan USDC micropayments**: `$0.10 Base USDC` (`eip155:8453`) directly to `0x681fe2a52ecee7291c06fc95ee4a0a6dbf625cbc` via Coinbase CDP x402 Facilitator.
- **18 high-signal defensive rules**: Line-by-line root-cause diagnostics, code snippets, defensive remediation guidance, and a `0–100` security health score (`A–F`).
- **Agent & Marketplace Ready**: Ships with `/.well-known/x402` (`extensions.bazaar`), `/openapi.json` (OpenAPI 3.1.0), `/.well-known/mcp/server-card.json`, Streamable HTTP `POST /mcp`, and stdio MCP (`src/mcp.ts`).

## Endpoints

| Method | Path | Pricing | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Free | Health check, active rule count, and x402 payment config |
| `GET` | `/v1/rules` | Free | Full catalog of the 18 defensive Solidity static analysis rules |
| `GET` | `/.well-known/x402` | Free | x402 payment discovery document with `extensions.bazaar` JSON Schemas |
| `GET` | `/openapi.json` | Free | OpenAPI 3.1.0 specification with `x-payment-info` metadata |
| `GET` | `/.well-known/mcp/server-card.json` | Free | MCP Server Card for Streamable HTTP auto-discovery |
| `POST` | `/v1/scan/preview` | Free | Returns `0–100` security score, severity summary, and top 1 sample finding |
| `POST` | `/v1/scan/full` | `$0.10` Base USDC | Full line-by-line vulnerability report, snippets, and defensive fixes (`X-PAYMENT`) |
| `POST` | `/mcp` | Mixed | Streamable HTTP MCP JSON-RPC 2.0 endpoint (`2025-03-26`) |

## Built-in Defensive Rules (18)

| ID | Severity | Category | Title |
| :--- | :--- | :--- | :--- |
| `SOL-001` | High | Token Handling | Unchecked ERC-20 Return Value (`SWC-104`) |
| `SOL-002` | Critical | Reentrancy | Reentrancy / Checks-Effects-Interactions (CEI) Violation (`SWC-107`) |
| `SOL-003` | Critical | Access Control | Missing Access Control on Privileged Function (`SWC-105`) |
| `SOL-004` | High | Access Control | Unsafe Authorization Using `tx.origin` (`SWC-115`) |
| `SOL-005` | Critical | Proxy & Delegation | Unprotected or Arbitrary Target `delegatecall` (`SWC-112`) |
| `SOL-006` | Critical | Proxy & Delegation | Unprotected Proxy Initializer |
| `SOL-007` | High | Oracle Security | Stale Oracle Price or Zero-Value Sentinel Confusion |
| `SOL-008` | High | Signature & Permit | Permit / Permit2 Front-Run DoS Trap |
| `SOL-009` | Critical | Flash Loans | Unvalidated Flash Loan Callback Caller (`msg.sender`) |
| `SOL-010` | Medium | Arithmetic & Precision | Precision Truncation (Division Before Multiplication) |
| `SOL-011` | Medium | Token Handling | Infinite Token Approval Residual (`type(uint256).max`) |
| `SOL-012` | Medium | Gas & DoS | Unbounded Loop Over Dynamic Storage Array (`SWC-128`) |
| `SOL-013` | High | ETH Accounting | Unsafe `msg.value` Handling (Loop Reuse or Excess ETH Lock) |
| `SOL-014` | High | Error Handling | Unchecked Low-Level Call Return Value (`SWC-104`) |
| `SOL-015` | Medium | Randomness | Predictable / Manipulable On-Chain Randomness (`SWC-120`) |
| `SOL-016` | High | DeFi / MEV | Zero Slippage Protection in DEX Swap (`amountOutMin = 0`) |
| `SOL-017` | Low | Compiler Hygiene | Floating or Outdated Solidity Compiler Pragma (`SWC-103`) |
| `SOL-018` | Medium | Cryptography & EVM | Unchecked `ecrecover` Zero-Address or Deprecated `selfdestruct` (`SWC-117`) |

## Quickstart (Node.js 24+)

```bash
cp .env.example .env
npm test
npm start
```

### Free Preview Scan

```bash
curl -sS -X POST http://localhost:8788/v1/scan/preview \
  -H "Content-Type: application/json" \
  -d '{"filename":"Vault.sol","source":"pragma solidity 0.8.24; contract Vault { mapping(address => uint256) public balances; function withdraw(uint256 a) external { (bool ok,) = msg.sender.call{value: a}(\"\"); require(ok); balances[msg.sender] -= a; } }"}'
```

### Paid Full Scan (`$0.10` Base USDC via x402)

1. Send `POST /v1/scan/full` without `X-PAYMENT` to receive `402 Payment Required` with `PAYMENT-REQUIRED` header and `extensions.bazaar`.
2. Sign an EIP-3009 Base USDC transfer authorization for `100000` atomic units (`$0.10`) to `0x681fe2a52ecee7291c06fc95ee4a0a6dbf625cbc`.
3. Re-send `POST /v1/scan/full` with `X-PAYMENT: <base64-payload>` to receive the complete line-by-line report, defensive fixes, and `X-PAYMENT-RESPONSE` settlement receipt.

## Deployment

- **Cloudflare Workers**: `npx wrangler deploy` (uses `wrangler.toml` & `src/worker.ts`)
- **Vercel**: `npx vercel --prod` (uses `vercel.json` & `api/index.ts`)
- **Docker**: `docker build -t x402-solidity-sentinel . && docker run -p 8788:8788 x402-solidity-sentinel`
- **Stdio MCP**: `npm run mcp`

## License

MIT
