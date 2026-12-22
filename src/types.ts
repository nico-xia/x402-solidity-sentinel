export type Severity = "critical" | "high" | "medium" | "low";
export type SecurityGrade = "A" | "B" | "C" | "D" | "F";

export interface RuleMetadata {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  swcId?: string;
  description: string;
  recommendation: string;
}

export interface VulnerabilityFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  swcId?: string;
  line: number;
  endLine?: number;
  contractName?: string;
  functionName?: string;
  snippet: string;
  rootCause: string;
  remediation: string;
}

export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface ScanRequestInput {
  source: string;
  filename?: string;
  contractName?: string;
}

export interface FullScanReport {
  filename: string;
  pragmaVersion: string | null;
  contractsAnalyzed: string[];
  linesAnalyzed: number;
  rulesExecuted: number;
  securityScore: number;
  grade: SecurityGrade;
  summary: SeveritySummary;
  findings: VulnerabilityFinding[];
  analyzedAt: string;
}

export interface PreviewSampleFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  line: number;
  contractName?: string;
  functionName?: string;
  summary: string;
  redacted: true;
}

export interface PreviewScanReport {
  filename: string;
  pragmaVersion: string | null;
  contractsAnalyzed: string[];
  linesAnalyzed: number;
  rulesExecuted: number;
  securityScore: number;
  grade: SecurityGrade;
  summary: SeveritySummary;
  sampleFinding: PreviewSampleFinding | null;
  redactedFindingsCount: number;
  analyzedAt: string;
}

export interface ParsedFunction {
  name: string;
  contractName: string;
  contractKind: "contract" | "abstract" | "library" | "interface";
  visibility: "public" | "external" | "internal" | "private" | "default";
  mutability: "pure" | "view" | "payable" | "nonpayable";
  modifiers: string[];
  signature: string;
  params: string;
  startLine: number;
  endLine: number;
  bodyStartLine: number;
  body: string;
  cleanBody: string;
  hasBody: boolean;
}

export interface ParsedContract {
  name: string;
  kind: "contract" | "abstract" | "library" | "interface";
  startLine: number;
  endLine: number;
  stateVariables: string[];
  functions: ParsedFunction[];
  cleanBody: string;
}

export interface ParsedSource {
  raw: string;
  clean: string;
  lines: string[];
  cleanLines: string[];
  pragmaVersion: string | null;
  pragmaLine: number | null;
  contracts: ParsedContract[];
}

export interface X402BazaarExtension {
  info: {
    input: {
      type: "http";
      method: "POST";
      bodyType: "json";
      body: Record<string, unknown>;
    };
    output: {
      type: "json";
      example: Record<string, unknown>;
    };
  };
  schema: Record<string, unknown>;
}

export interface X402Extensions {
  bazaar: X402BazaarExtension;
}

export interface X402PaymentRequirements {
  scheme: "exact";
  network: string;
  maxAmountRequired: string;
  resource: string;
  description: string;
  mimeType: string;
  payTo: string;
  maxTimeoutSeconds: number;
  asset: string;
  extra: {
    name: string;
    version: string;
    chainId: number;
    networkAlias: string;
    assetSymbol: string;
    assetDecimals: number;
  };
}

export interface X402PaymentPayload {
  x402Version: number;
  scheme: string;
  network: string;
  payload: Record<string, unknown>;
}

export interface X402VerificationResult {
  ok: boolean;
  statusCode: number;
  error?: string;
  payer?: string;
  txHash?: string;
  network?: string;
  settled?: boolean;
}

export interface X402DiscoveryDocument {
  x402Version: number;
  service: {
    name: string;
    version: string;
    description: string;
    iconUrl?: string;
    openapiUrl: string;
    mcpEndpoint: string;
    mcpServerCardUrl: string;
  };
  payment: {
    scheme: "exact";
    payTo: string;
    network: string;
    networkAlias: string;
    chainId: number;
    asset: string;
    assetSymbol: string;
    assetDecimals: number;
    facilitatorUrl: string;
  };
  resources: {
    path: string;
    method: "POST";
    priceAtomic: string;
    priceUsdc: string;
    description: string;
    accepts: X402PaymentRequirements[];
    extensions: X402Extensions;
  }[];
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
