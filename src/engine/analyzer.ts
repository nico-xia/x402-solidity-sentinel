import type {
  FullScanReport,
  PreviewSampleFinding,
  PreviewScanReport,
  ScanRequestInput,
  SecurityGrade,
  Severity,
  SeveritySummary,
  VulnerabilityFinding
} from "../types.ts";
import { parseSoliditySource } from "./parser.ts";
import { listRuleMetadata, SECURITY_RULES } from "./rules.ts";

export { listRuleMetadata, SECURITY_RULES };

export const MAX_SOURCE_CHARS = 250_000;

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3
};

export function computeSecurityScore(findings: VulnerabilityFinding[]): { score: number; grade: SecurityGrade } {
  let score = 100;
  for (const f of findings) {
    score -= SEVERITY_PENALTY[f.severity];
  }
  score = Math.max(0, Math.min(100, score));

  let grade: SecurityGrade;
  if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 35) grade = "D";
  else grade = "F";

  return { score, grade };
}

export function summarizeFindings(findings: VulnerabilityFinding[]): SeveritySummary {
  const summary: SeveritySummary = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    summary[f.severity]++;
  }
  return summary;
}

export function validateScanInput(input: unknown): { ok: true; value: ScanRequestInput } | { ok: false; error: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Request body must be a JSON object containing a non-empty Solidity 'source' string." };
  }
  const obj = input as Record<string, unknown>;
  if (typeof obj.source !== "string" || obj.source.trim().length === 0) {
    return { ok: false, error: "Missing or empty 'source' field (expected Solidity source code string)." };
  }
  if (obj.source.length > MAX_SOURCE_CHARS) {
    return {
      ok: false,
      error: `Solidity source exceeds maximum allowed size of ${MAX_SOURCE_CHARS} characters.`
    };
  }
  const filename = typeof obj.filename === "string" && obj.filename.trim() ? obj.filename.trim().slice(0, 128) : "Contract.sol";
  const contractName = typeof obj.contractName === "string" && obj.contractName.trim() ? obj.contractName.trim().slice(0, 128) : undefined;
  return {
    ok: true,
    value: {
      source: obj.source,
      filename,
      ...(contractName ? { contractName } : {})
    }
  };
}

export function analyzeSolidityFull(input: ScanRequestInput): FullScanReport {
  const parsed = parseSoliditySource(input.source);
  const rawFindings: VulnerabilityFinding[] = [];

  for (const rule of SECURITY_RULES) {
    const ruleFindings = rule.check(parsed);
    rawFindings.push(...ruleFindings);
  }

  // Optional filter by contractName if specified
  const filtered = input.contractName
    ? rawFindings.filter((f) => !f.contractName || f.contractName === input.contractName)
    : rawFindings;

  // Deduplicate by (ruleId, line)
  const seen = new Set<string>();
  const findings: VulnerabilityFinding[] = [];
  for (const f of filtered) {
    const key = `${f.ruleId}:${f.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(f);
  }

  // Sort by severity (critical first), then line ascending, then ruleId
  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const { score, grade } = computeSecurityScore(findings);
  const summary = summarizeFindings(findings);

  return {
    filename: input.filename || "Contract.sol",
    pragmaVersion: parsed.pragmaVersion,
    contractsAnalyzed: parsed.contracts.map((c) => c.name),
    linesAnalyzed: parsed.lines.length,
    rulesExecuted: SECURITY_RULES.length,
    securityScore: score,
    grade,
    summary,
    findings,
    analyzedAt: new Date().toISOString()
  };
}

export function analyzeSolidityPreview(input: ScanRequestInput): PreviewScanReport {
  const full = analyzeSolidityFull(input);
  const first = full.findings[0];
  const sampleFinding: PreviewSampleFinding | null = first
    ? {
        ruleId: first.ruleId,
        title: first.title,
        severity: first.severity,
        category: first.category,
        line: first.line,
        ...(first.contractName ? { contractName: first.contractName } : {}),
        ...(first.functionName ? { functionName: first.functionName } : {}),
        summary: first.rootCause,
        redacted: true
      }
    : null;

  return {
    filename: full.filename,
    pragmaVersion: full.pragmaVersion,
    contractsAnalyzed: full.contractsAnalyzed,
    linesAnalyzed: full.linesAnalyzed,
    rulesExecuted: full.rulesExecuted,
    securityScore: full.securityScore,
    grade: full.grade,
    summary: full.summary,
    sampleFinding,
    redactedFindingsCount: Math.max(0, full.findings.length - (sampleFinding ? 1 : 0)),
    analyzedAt: full.analyzedAt
  };
}
