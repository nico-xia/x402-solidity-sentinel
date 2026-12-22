export interface AppConfig {
  host: string;
  port: number;
  publicBaseUrl: string;
  payTo: string;
  network: string;
  networkAlias: string;
  chainId: number;
  asset: string;
  assetSymbol: string;
  assetDecimals: number;
  facilitatorUrl: string;
  facilitatorAuthHeader?: string;
  cdpApiKeyId?: string;
  cdpApiKeySecret?: string;
  iconUrl?: string;
  autoSettle: boolean;
  priceScanFullAtomic: string;
  upstreamTimeoutMs: number;
}

export const DEFAULT_PAY_TO = "0x681fe2a52ecee7291c06fc95ee4a0a6dbf625cbc";
export const DEFAULT_NETWORK = "eip155:8453";
export const DEFAULT_ASSET_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const CDP_MAINNET_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";
export const DEFAULT_PRICE_SCAN_FULL_ATOMIC = "100000"; // $0.10 USDC (6 decimals)

export const TESTNET_NETWORK = "eip155:84532";
export const TESTNET_ASSET_BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const TESTNET_FACILITATOR_URL = "https://x402.org/facilitator";

function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseAtomicAmount(value: string | undefined, fallback: string): string {
  if (!value) return fallback;
  return /^[1-9][0-9]*$/.test(value.trim()) ? value.trim() : fallback;
}

function resolveNetworkPreset(rawNetwork: string | undefined): {
  network: string;
  networkAlias: string;
  chainId: number;
  defaultAsset: string;
  defaultFacilitatorUrl: string;
} {
  const normalized = (rawNetwork?.trim() || DEFAULT_NETWORK).toLowerCase();
  if (normalized === TESTNET_NETWORK || normalized === "base-sepolia") {
    return {
      network: TESTNET_NETWORK,
      networkAlias: "base-sepolia",
      chainId: 84532,
      defaultAsset: TESTNET_ASSET_BASE_SEPOLIA_USDC,
      defaultFacilitatorUrl: TESTNET_FACILITATOR_URL
    };
  }
  return {
    network: rawNetwork?.trim() || DEFAULT_NETWORK,
    networkAlias: "base",
    chainId: 8453,
    defaultAsset: DEFAULT_ASSET_BASE_USDC,
    defaultFacilitatorUrl: CDP_MAINNET_FACILITATOR_URL
  };
}

function getDefaultEnv(): Record<string, string | undefined> {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env ?? {};
}

export function loadConfig(env: Record<string, string | undefined> = getDefaultEnv()): AppConfig {
  const port = parsePositiveInt(env.PORT, 8788);
  const host = env.HOST?.trim() || "0.0.0.0";
  const publicBaseUrl = (env.PUBLIC_BASE_URL?.trim() || `http://localhost:${port}`).replace(/\/+$/, "");
  const preset = resolveNetworkPreset(env.X402_NETWORK);
  const payTo = env.PAY_TO_ADDRESS?.trim() || env.X402_PAY_TO?.trim() || DEFAULT_PAY_TO;

  return {
    host,
    port,
    publicBaseUrl,
    payTo,
    network: preset.network,
    networkAlias: preset.networkAlias,
    chainId: preset.chainId,
    asset: env.X402_ASSET?.trim() || preset.defaultAsset,
    assetSymbol: "USDC",
    assetDecimals: 6,
    facilitatorUrl: (env.X402_FACILITATOR_URL?.trim() || preset.defaultFacilitatorUrl).replace(/\/+$/, ""),
    facilitatorAuthHeader: env.X402_FACILITATOR_AUTH_HEADER?.trim() || undefined,
    cdpApiKeyId: env.CDP_API_KEY_ID?.trim() || undefined,
    cdpApiKeySecret: env.CDP_API_KEY_SECRET?.trim() || undefined,
    iconUrl: env.X402_ICON_URL?.trim() || undefined,
    autoSettle: env.X402_AUTO_SETTLE !== "false",
    priceScanFullAtomic: parseAtomicAmount(env.PRICE_SCAN_FULL_USDC_ATOMIC, DEFAULT_PRICE_SCAN_FULL_ATOMIC),
    upstreamTimeoutMs: parsePositiveInt(env.UPSTREAM_TIMEOUT_MS, 12_000)
  };
}

export function formatUsdcFromAtomic(atomic: string): string {
  const num = BigInt(atomic);
  const whole = num / 1_000_000n;
  const frac = (num % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  if (!frac) return `${whole}.00`;
  return frac.length === 1 ? `${whole}.${frac}0` : `${whole}.${frac}`;
}
