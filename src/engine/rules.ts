import type { ParsedContract, ParsedFunction, ParsedSource, RuleMetadata, VulnerabilityFinding } from "../types.ts";

export interface SecurityRule {
  meta: RuleMetadata;
  check: (source: ParsedSource) => VulnerabilityFinding[];
}

function getSnippet(source: ParsedSource, line: number): string {
  const idx = Math.max(0, Math.min(source.lines.length - 1, line - 1));
  return (source.lines[idx] ?? "").trim();
}

function lineOfIndexInBody(fn: ParsedFunction, offsetInBody: number): number {
  const prefix = fn.cleanBody.slice(0, Math.max(0, offsetInBody));
  let newlines = 0;
  for (let i = 0; i < prefix.length; i++) {
    if (prefix[i] === "\n") newlines++;
  }
  return fn.bodyStartLine + newlines;
}

function isPublicOrExternal(fn: ParsedFunction): boolean {
  return fn.visibility === "public" || fn.visibility === "external" || fn.visibility === "default";
}

const ACCESS_CONTROL_MODIFIER_RE = /^(only[A-Z_].*|auth|authorized|restricted|requiresAuth|adminOnly|ownerOnly|governanceOnly|whenNotPaused|role[A-Z_].*|checkRole)$/i;
const REENTRANCY_MODIFIER_RE = /^(nonReentrant|noReentrant|lock|locked|reentrancyGuard)$/i;
const INITIALIZER_MODIFIER_RE = /^(initializer|reinitializer|onlyInitializing)$/i;

function hasAccessControl(fn: ParsedFunction): boolean {
  if (fn.modifiers.some((m) => ACCESS_CONTROL_MODIFIER_RE.test(m))) {
    return true;
  }
  const body = fn.cleanBody;
  // Inline msg.sender or role check
  if (/\b(require|if)\s*\([^;]*\bmsg\.sender\b/.test(body)) {
    return true;
  }
  if (/\b(_checkOwner|_checkRole|hasRole|_onlyOwner|checkAccess|isAuthorized)\s*\(/.test(body)) {
    return true;
  }
  return false;
}

function hasReentrancyGuard(fn: ParsedFunction): boolean {
  return fn.modifiers.some((m) => REENTRANCY_MODIFIER_RE.test(m));
}

function makeFinding(
  meta: RuleMetadata,
  source: ParsedSource,
  line: number,
  rootCause: string,
  opts: { contractName?: string; functionName?: string; endLine?: number; remediation?: string } = {}
): VulnerabilityFinding {
  return {
    ruleId: meta.id,
    title: meta.title,
    severity: meta.severity,
    category: meta.category,
    ...(meta.swcId ? { swcId: meta.swcId } : {}),
    line,
    ...(opts.endLine ? { endLine: opts.endLine } : {}),
    ...(opts.contractName ? { contractName: opts.contractName } : {}),
    ...(opts.functionName ? { functionName: opts.functionName } : {}),
    snippet: getSnippet(source, line),
    rootCause,
    remediation: opts.remediation ?? meta.recommendation
  };
}

function forEachConcreteFunction(
  source: ParsedSource,
  visitor: (fn: ParsedFunction, contract: ParsedContract) => void
): void {
  for (const contract of source.contracts) {
    if (contract.kind === "interface") continue;
    for (const fn of contract.functions) {
      if (!fn.hasBody) continue;
      visitor(fn, contract);
    }
  }
}

// =============================================================================
// SOL-001: Unchecked ERC-20 Return Value
// =============================================================================
const SOL_001: SecurityRule = {
  meta: {
    id: "SOL-001",
    title: "Unchecked ERC-20 Return Value",
    severity: "high",
    category: "Token Handling",
    swcId: "SWC-104",
    description: "Detects direct ERC-20 transfer/transferFrom/approve calls whose boolean return value is not checked.",
    recommendation: "Use OpenZeppelin SafeERC20 (safeTransfer, safeTransferFrom, forceApprove) so both boolean-false and non-standard void-returning tokens (e.g. USDT) revert on failure."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const bodyLines = fn.cleanBody.split("\n");
      for (let i = 0; i < bodyLines.length; i++) {
        const lineText = bodyLines[i];
        const match = lineText.match(/\.(transfer|transferFrom|approve)\s*\(/);
        if (!match) continue;
        // Skip SafeERC20 helpers, payable ETH .transfer(), or checked return values
        if (/\.(safeTransfer|safeTransferFrom|safeApprove|forceApprove|safeIncreaseAllowance)\s*\(/.test(lineText)) {
          continue;
        }
        // Skip native ETH payable(x).transfer(amount) (1 arg and payable/msg.sender/owner/recipient)
        if (match[1] === "transfer" && /payable\s*\([^)]*\)\s*\.transfer\s*\(/.test(lineText)) {
          continue;
        }
        const trimmed = lineText.trim();
        const isChecked =
          /^(require|assert|if|return)\b/.test(trimmed) ||
          /(=|&&|\|\||!)\s*[^;]*\.(transfer|transferFrom|approve)\s*\(/.test(trimmed);
        if (!isChecked) {
          const line = fn.bodyStartLine + i;
          findings.push(
            makeFinding(
              SOL_001.meta,
              source,
              line,
              `ERC-20 ${match[1]}() return value is ignored; tokens returning false instead of reverting will silently fail.`,
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-002: Reentrancy / CEI Order Violation
// =============================================================================
const SOL_002: SecurityRule = {
  meta: {
    id: "SOL-002",
    title: "Reentrancy / Checks-Effects-Interactions (CEI) Violation",
    severity: "critical",
    category: "Reentrancy",
    swcId: "SWC-107",
    description: "Detects state variable mutations occurring after an external call without a reentrancy guard.",
    recommendation: "Follow Checks-Effects-Interactions (update all state variables before making external calls) and protect state-changing external entrypoints with OpenZeppelin ReentrancyGuard (nonReentrant)."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (fn.mutability === "view" || fn.mutability === "pure") return;
      if (hasReentrancyGuard(fn)) return;
      if (contract.stateVariables.length === 0) return;

      const extCallRe = /\.(call|send|transfer|safeTransfer|safeTransferFrom|delegatecall)\s*[{(]/g;
      const firstCall = extCallRe.exec(fn.cleanBody);
      if (!firstCall) return;

      const afterCall = fn.cleanBody.slice(firstCall.index + firstCall[0].length);
      for (const stateVar of contract.stateVariables) {
        const escaped = stateVar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const writeRe = new RegExp(`\\b${escaped}\\b(?:\\s*\\[[^\\]]+\\])*\\s*(?:\\+=|-=|\\*=|/=|=(?!=)|\\+\\+|--)` );
        const writeMatch = writeRe.exec(afterCall);
        if (writeMatch) {
          const line = lineOfIndexInBody(fn, firstCall.index);
          const writeLine = lineOfIndexInBody(fn, firstCall.index + firstCall[0].length + writeMatch.index);
          findings.push(
            makeFinding(
              SOL_002.meta,
              source,
              line,
              `External call at line ${line} precedes state write to '${stateVar}' at line ${writeLine} without nonReentrant protection.`,
              { contractName: contract.name, functionName: fn.name, endLine: writeLine }
            )
          );
          break;
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-003: Missing Access Control on Privileged Function
// =============================================================================
const PRIVILEGED_FN_NAME_RE = /^(mint|burn|burnFrom|withdraw|withdrawAll|withdrawFees|emergencyWithdraw|drain|sweep|rescue|rescueTokens|pause|unpause|setOwner|transferOwnership|setAdmin|setFee|setFeeRecipient|setTreasury|setOracle|setPriceFeed|setImplementation|upgradeTo|upgradeToAndCall|kill|destroy|close|setGovernance|grantRole|revokeRole)$/i;

const SOL_003: SecurityRule = {
  meta: {
    id: "SOL-003",
    title: "Missing Access Control on Privileged Function",
    severity: "critical",
    category: "Access Control",
    swcId: "SWC-105",
    description: "Detects public/external privileged functions (mint, withdraw, setFee, pause, upgradeTo, etc.) without role or owner authorization.",
    recommendation: "Restrict privileged functions using OpenZeppelin Ownable2Step (onlyOwner) or AccessControl (onlyRole) and emit governance events on sensitive state changes."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (fn.name === "constructor" || fn.name === "receive" || fn.name === "fallback") return;
      if (!isPublicOrExternal(fn) || fn.mutability === "view" || fn.mutability === "pure") return;
      if (hasAccessControl(fn)) return;

      const isPrivilegedName = PRIVILEGED_FN_NAME_RE.test(fn.name);
      const hasSelfDestruct = /\bselfdestruct\s*\(/.test(fn.cleanBody);
      if (!isPrivilegedName && !hasSelfDestruct) return;

      // Exempt user-facing withdraw(amount) when it checks/decrements msg.sender's own balance mapping
      if (/^withdraw$/i.test(fn.name) && /\[\s*msg\.sender\s*\]/.test(fn.cleanBody)) {
        return;
      }

      findings.push(
        makeFinding(
          SOL_003.meta,
          source,
          fn.startLine,
          `Privileged ${fn.visibility} function '${fn.name}()' has no access-control modifier or msg.sender authorization check.`,
          { contractName: contract.name, functionName: fn.name }
        )
      );
    });
    return findings;
  }
};

// =============================================================================
// SOL-004: tx.origin Authorization
// =============================================================================
const SOL_004: SecurityRule = {
  meta: {
    id: "SOL-004",
    title: "Unsafe Authorization Using tx.origin",
    severity: "high",
    category: "Access Control",
    swcId: "SWC-115",
    description: "Detects authorization checks relying on tx.origin, which can be exploited via phishing intermediary contracts.",
    recommendation: "Replace tx.origin with msg.sender for all authentication and authorization checks."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const re = /\btx\.origin\b\s*(==|!=)|(==|!=)\s*\btx\.origin\b/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_004.meta,
            source,
            line,
            "Authorization compares against tx.origin instead of msg.sender, enabling phishing contract impersonation.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-005: Unprotected delegatecall / Arbitrary Target
// =============================================================================
const SOL_005: SecurityRule = {
  meta: {
    id: "SOL-005",
    title: "Unprotected or Arbitrary Target delegatecall",
    severity: "critical",
    category: "Proxy & Delegation",
    swcId: "SWC-112",
    description: "Detects delegatecall invocations reachable without strict access control or targeting untrusted user-supplied addresses.",
    recommendation: "Never allow arbitrary user-supplied targets in delegatecall. Restrict delegation to audited immutable implementations or strictly owner/governance-gated UUPS/Transparent proxies."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const re = /([A-Za-z_][A-Za-z0-9_]*)\s*\.delegatecall\s*\(/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const targetIdent = match[1];
        const targetIsParam = new RegExp(`\\b${targetIdent}\\b`).test(fn.params);
        const unprotected = isPublicOrExternal(fn) && !hasAccessControl(fn);
        if (unprotected || targetIsParam) {
          const line = lineOfIndexInBody(fn, match.index);
          const reason = targetIsParam
            ? `delegatecall targets function parameter '${targetIdent}', allowing callers to execute arbitrary code in this contract's storage context.`
            : `delegatecall to '${targetIdent}' is exposed via ${fn.visibility} function '${fn.name}()' without access control.`;
          findings.push(
            makeFinding(SOL_005.meta, source, line, reason, {
              contractName: contract.name,
              functionName: fn.name
            })
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-006: Unprotected Proxy Initializer
// =============================================================================
const SOL_006: SecurityRule = {
  meta: {
    id: "SOL-006",
    title: "Unprotected Proxy Initializer",
    severity: "critical",
    category: "Proxy & Delegation",
    description: "Detects public/external initialize() functions missing an initializer guard, enabling front-running or re-initialization takeover.",
    recommendation: "Use OpenZeppelin Initializable with the initializer modifier and invoke _disableInitializers() inside the implementation constructor."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (!isPublicOrExternal(fn)) return;
      if (!/^(initialize|init|__[A-Za-z0-9_]+_init)$/i.test(fn.name)) return;
      if (fn.modifiers.some((m) => INITIALIZER_MODIFIER_RE.test(m))) return;
      const hasManualGuard = /\b(initialized|_initialized)\b/.test(fn.cleanBody);
      if (hasManualGuard) return;

      findings.push(
        makeFinding(
          SOL_006.meta,
          source,
          fn.startLine,
          `Initializer '${fn.name}()' lacks an initializer/reinitializer modifier or one-time initialization guard, allowing any caller to re-initialize contract state.`,
          { contractName: contract.name, functionName: fn.name }
        )
      );
    });
    return findings;
  }
};

// =============================================================================
// SOL-007: Stale Oracle Price / Zero-Value Sentinel Confusion
// =============================================================================
const SOL_007: SecurityRule = {
  meta: {
    id: "SOL-007",
    title: "Stale Oracle Price or Zero-Value Sentinel Confusion",
    severity: "high",
    category: "Oracle Security",
    description: "Detects Chainlink latestRoundData() calls missing freshness/positive-price validation, or ambiguous zero-value sentinel checks.",
    recommendation: "Validate answer > 0, updatedAt > 0, block.timestamp - updatedAt <= maxStaleness, and answeredInRound >= roundId on every oracle read. Use explicit boolean flags instead of 0 as a sentinel value."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const oracleMatch = /\.latestRoundData\s*\(\s*\)/.exec(fn.cleanBody);
      if (oracleMatch) {
        const hasPositiveCheck = /\b(answer|price|rate)\s*(>|<=|>=)\s*0|\b0\s*<\s*(answer|price|rate)/.test(fn.cleanBody);
        const hasStalenessCheck =
          /\bupdatedAt\b/.test(fn.cleanBody) &&
          (/block\.timestamp/.test(fn.cleanBody) || /heartbeat|staleness|maxDelay|maxAge/i.test(fn.cleanBody));
        if (!hasPositiveCheck || !hasStalenessCheck) {
          const line = lineOfIndexInBody(fn, oracleMatch.index);
          const missing: string[] = [];
          if (!hasPositiveCheck) missing.push("positive price check (answer > 0)");
          if (!hasStalenessCheck) missing.push("staleness check on updatedAt vs block.timestamp");
          findings.push(
            makeFinding(
              SOL_007.meta,
              source,
              line,
              `Oracle latestRoundData() call is missing ${missing.join(" and ")}.`,
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-008: Permit / Permit2 Front-Run Fallback Trap
// =============================================================================
const SOL_008: SecurityRule = {
  meta: {
    id: "SOL-008",
    title: "Permit / Permit2 Front-Run DoS Trap",
    severity: "high",
    category: "Signature & Permit",
    description: "Detects direct .permit() calls not wrapped in try/catch, allowing mempool front-runners to DoS user transactions by consuming the nonce first.",
    recommendation: "Wrap external ERC-2612 or Permit2 permit() calls in try ... catch {} so that a front-run permit does not revert the subsequent transferFrom()."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const re = /\.permit\s*\(/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const preceding = fn.cleanBody.slice(Math.max(0, match.index - 80), match.index);
        const wrappedInTry = /\btry\b[^{};]*$/.test(preceding);
        if (!wrappedInTry) {
          const line = lineOfIndexInBody(fn, match.index);
          findings.push(
            makeFinding(
              SOL_008.meta,
              source,
              line,
              "Direct .permit() invocation is not wrapped in try/catch; an attacker can extract the signature from the mempool and front-run permit() to cause this transaction to revert.",
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-009: Unvalidated Flash Loan Callback msg.sender
// =============================================================================
const FLASH_CALLBACK_RE = /^(executeOperation|onFlashLoan|uniswapV2Call|uniswapV3FlashCallback|uniswapV3SwapCallback|pancakeV3FlashCallback|receiveFlashLoan|callFunction)$/;

const SOL_009: SecurityRule = {
  meta: {
    id: "SOL-009",
    title: "Unvalidated Flash Loan Callback Caller",
    severity: "critical",
    category: "Flash Loans",
    description: "Detects flash loan callback handlers that fail to validate msg.sender against the trusted lending pool or factory.",
    recommendation: "Verify msg.sender == address(trustedPool) (and initiator == address(this) for EIP-3156 / Aave callbacks) at the very beginning of every flash loan callback."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (!FLASH_CALLBACK_RE.test(fn.name)) return;
      if (!hasAccessControl(fn)) {
        findings.push(
          makeFinding(
            SOL_009.meta,
            source,
            fn.startLine,
            `Flash loan callback '${fn.name}()' does not validate msg.sender against a trusted pool/lender, allowing arbitrary external callers to spoof callback state transitions.`,
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-010: Precision Loss / Division Before Multiplication
// =============================================================================
const SOL_010: SecurityRule = {
  meta: {
    id: "SOL-010",
    title: "Precision Truncation (Division Before Multiplication)",
    severity: "medium",
    category: "Arithmetic & Precision",
    description: "Detects integer division performed before multiplication, which truncates intermediate precision in Solidity.",
    recommendation: "Always multiply before dividing (e.g., Math.mulDiv(a, c, b) or (a * c) / b) to preserve precision and avoid rounding-to-zero exploits."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const bodyLines = fn.cleanBody.split("\n");
      for (let i = 0; i < bodyLines.length; i++) {
        const lineText = bodyLines[i];
        // Match (expr / expr) * expr or ident / ident * ident
        const divBeforeMul =
          /\([^()]*\/[^()]*\)\s*\*/.test(lineText) ||
          /\b[A-Za-z0-9_]+\s*\/\s*[A-Za-z0-9_]+\s*\*\s*[A-Za-z0-9_]+/.test(lineText);
        if (divBeforeMul) {
          const line = fn.bodyStartLine + i;
          findings.push(
            makeFinding(
              SOL_010.meta,
              source,
              line,
              "Integer division is executed before multiplication, causing precision truncation that can yield zero fees or incorrect share accounting.",
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-011: Infinite Approval Residual
// =============================================================================
const SOL_011: SecurityRule = {
  meta: {
    id: "SOL-011",
    title: "Infinite Token Approval Residual",
    severity: "medium",
    category: "Token Handling",
    description: "Detects unlimited ERC-20 approvals using type(uint256).max or 2**256 - 1, leaving residual allowance risk.",
    recommendation: "Approve only the exact required amount for each operation and reset residual allowance to 0 afterward."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const re = /\.(?:approve|safeApprove|forceApprove)\s*\([^;)]*(?:type\s*\(\s*uint256\s*\)\.max|2\s*\*\*\s*256\s*-\s*1|0xffff{10,})/gi;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_011.meta,
            source,
            line,
            "Grants unlimited token approval (type(uint256).max), exposing all contract-held tokens if the spender is compromised or upgraded.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-012: Unbounded Loop Over Storage Array (Gas DoS)
// =============================================================================
const SOL_012: SecurityRule = {
  meta: {
    id: "SOL-012",
    title: "Unbounded Loop Over Dynamic Storage Array",
    severity: "medium",
    category: "Gas & DoS",
    swcId: "SWC-128",
    description: "Detects loops iterating over the full .length of a contract storage array without pagination bounds.",
    recommendation: "Use pull-over-push withdrawal patterns or paginate loops with caller-supplied start/limit indices and a strict maximum batch size."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (contract.stateVariables.length === 0) return;
      const re = /\bfor\s*\([^;]*;[^;]*<\s*([A-Za-z_][A-Za-z0-9_]*)\.length\s*;/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const arrName = match[1];
        if (!contract.stateVariables.includes(arrName)) continue;
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_012.meta,
            source,
            line,
            `Loop iterates over unbounded storage array '${arrName}.length', risking out-of-gas DoS as the array grows.`,
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-013: msg.value Reuse in Loop or Excess ETH Locked
// =============================================================================
const SOL_013: SecurityRule = {
  meta: {
    id: "SOL-013",
    title: "Unsafe msg.value Handling (Loop Reuse or Excess ETH Lock)",
    severity: "high",
    category: "ETH Accounting",
    description: "Detects msg.value referenced inside a loop (double-counting ETH) or payable functions accepting msg.value >= cost without refunding excess ETH.",
    recommendation: "Never read msg.value inside a loop—track remaining value in a local variable. For fixed-price payable calls, require exact msg.value == cost or refund (msg.value - cost) to the caller."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      if (fn.mutability !== "payable") return;
      // Case A: msg.value inside a for/while loop
      const loopMatch = /\b(?:for|while)\s*\([^)]*\)\s*\{[^}]*\bmsg\.value\b/.exec(fn.cleanBody);
      if (loopMatch) {
        const line = lineOfIndexInBody(fn, loopMatch.index);
        findings.push(
          makeFinding(
            SOL_013.meta,
            source,
            line,
            "msg.value is evaluated inside a loop, allowing a single ETH deposit to be counted multiple times across iterations.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
        return;
      }

      // Case B: payable function requires msg.value >= price but never refunds excess
      const geMatch = /\bmsg\.value\s*>=\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(fn.cleanBody);
      if (geMatch) {
        const hasRefund =
          /\bmsg\.value\s*-/.test(fn.cleanBody) ||
          /\brefund\b/i.test(fn.cleanBody) ||
          /\.call\s*\{\s*value\s*:/.test(fn.cleanBody);
        if (!hasRefund) {
          const line = lineOfIndexInBody(fn, geMatch.index);
          findings.push(
            makeFinding(
              SOL_013.meta,
              source,
              line,
              `Payable function checks msg.value >= ${geMatch[1]} without refunding excess ETH, permanently locking overpayments in the contract.`,
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-014: Unchecked Low-Level Call Return Value
// =============================================================================
const SOL_014: SecurityRule = {
  meta: {
    id: "SOL-014",
    title: "Unchecked Low-Level Call Return Value",
    severity: "high",
    category: "Error Handling",
    swcId: "SWC-104",
    description: "Detects low-level .call / .send / .delegatecall / .staticcall invocations whose boolean success flag is ignored.",
    recommendation: "Capture the (bool success, ) return value of every low-level call and explicitly revert if !success."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const bodyLines = fn.cleanBody.split("\n");
      for (let i = 0; i < bodyLines.length; i++) {
        const lineText = bodyLines[i];
        const match = lineText.match(/\.(call|send|delegatecall|staticcall)\s*[{(]/);
        if (!match) continue;
        const trimmed = lineText.trim();
        const captured =
          /^(require|assert|if|return)\b/.test(trimmed) ||
          /\(\s*(bool\s+)?[A-Za-z_][A-Za-z0-9_]*\s*,?[^)]*\)\s*=/.test(trimmed) ||
          /^(bool\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(trimmed);
        if (!captured) {
          const line = fn.bodyStartLine + i;
          findings.push(
            makeFinding(
              SOL_014.meta,
              source,
              line,
              `Low-level .${match[1]}() return value is ignored; failed calls will silently continue execution.`,
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-015: Weak On-Chain Randomness
// =============================================================================
const SOL_015: SecurityRule = {
  meta: {
    id: "SOL-015",
    title: "Predictable / Manipulable On-Chain Randomness",
    severity: "medium",
    category: "Randomness",
    swcId: "SWC-120",
    description: "Detects randomness derived from block.timestamp, block.prevrandao, block.difficulty, or blockhash.",
    recommendation: "Use a verifiable randomness oracle (e.g., Chainlink VRF v2.5) or commit-reveal scheme instead of validator-influenceable block attributes."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const re = /(?:keccak256\s*\([^;]*\b(?:block\.timestamp|block\.prevrandao|block\.difficulty|blockhash)\b|\b(?:block\.timestamp|block\.prevrandao|block\.difficulty|blockhash)\b[^;]*%)/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(fn.cleanBody)) !== null) {
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_015.meta,
            source,
            line,
            "Derives entropy from block attributes (timestamp/prevrandao/blockhash), which block proposers can bias or predict.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-016: Zero Slippage Protection in DEX Swap
// =============================================================================
const SOL_016: SecurityRule = {
  meta: {
    id: "SOL-016",
    title: "Zero Slippage Protection in DEX Swap (MEV Sandwich Risk)",
    severity: "high",
    category: "DeFi / MEV",
    description: "Detects DEX swap calls with amountOutMin / amountOutMinimum hardcoded to 0, exposing swaps to 100% sandwich extraction.",
    recommendation: "Pass a caller-supplied or oracle-derived non-zero amountOutMinimum and enforce a tight transaction deadline."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const structZeroRe = /\b(?:amountOutMinimum|amountOutMin|minAmountOut)\s*:\s*0\b/g;
      let match: RegExpExecArray | null;
      while ((match = structZeroRe.exec(fn.cleanBody)) !== null) {
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_016.meta,
            source,
            line,
            "DEX swap configures minimum output amount to 0, allowing MEV searchers to sandwich the swap for maximum slippage.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
      const v2SwapRe = /\bswapExact(?:TokensForTokens|ETHForTokens|TokensForETH)\s*\(\s*[^,]+,\s*0\s*,/g;
      while ((match = v2SwapRe.exec(fn.cleanBody)) !== null) {
        const line = lineOfIndexInBody(fn, match.index);
        findings.push(
          makeFinding(
            SOL_016.meta,
            source,
            line,
            "Uniswap V2-style swap passes 0 for amountOutMin, leaving the swap completely unprotected against sandwich attacks.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

// =============================================================================
// SOL-017: Floating or Outdated Solidity Pragma
// =============================================================================
const SOL_017: SecurityRule = {
  meta: {
    id: "SOL-017",
    title: "Floating or Outdated Solidity Compiler Pragma",
    severity: "low",
    category: "Compiler Hygiene",
    swcId: "SWC-103",
    description: "Detects floating pragma (^ or >=) or pre-0.8.0 compiler versions lacking built-in arithmetic overflow checks.",
    recommendation: "Pin production contracts to a specific audited Solidity >=0.8.20 compiler version (e.g., pragma solidity 0.8.24;)."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    if (!source.pragmaVersion || !source.pragmaLine) return findings;
    const v = source.pragmaVersion;
    const isPre08 = /0\.[4567]\./.test(v);
    const isFloating = /[\^><]/.test(v);
    if (isPre08) {
      findings.push(
        makeFinding(
          SOL_017.meta,
          source,
          source.pragmaLine,
          `Pragma '${v}' targets Solidity <0.8.0 without built-in overflow/underflow checks.`
        )
      );
    } else if (isFloating) {
      findings.push(
        makeFinding(
          SOL_017.meta,
          source,
          source.pragmaLine,
          `Floating pragma '${v}' allows compilation with unintended compiler versions; pin an exact version for deterministic builds.`
        )
      );
    }
    return findings;
  }
};

// =============================================================================
// SOL-018: Unchecked ecrecover Zero-Address / Deprecated selfdestruct
// =============================================================================
const SOL_018: SecurityRule = {
  meta: {
    id: "SOL-018",
    title: "Unchecked ecrecover Zero-Address or Deprecated selfdestruct",
    severity: "medium",
    category: "Cryptography & EVM",
    swcId: "SWC-117",
    description: "Detects ecrecover() calls without checking signer != address(0) (or malleable signatures) and deprecated EIP-6780 selfdestruct usage.",
    recommendation: "Use OpenZeppelin ECDSA.recover() (which rejects malleable s-values and address(0)) and avoid deprecated selfdestruct()."
  },
  check(source) {
    const findings: VulnerabilityFinding[] = [];
    forEachConcreteFunction(source, (fn, contract) => {
      const ecMatch = /\becrecover\s*\(/.exec(fn.cleanBody);
      if (ecMatch) {
        const checksZero = /!=\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*!=/.test(fn.cleanBody);
        if (!checksZero) {
          const line = lineOfIndexInBody(fn, ecMatch.index);
          findings.push(
            makeFinding(
              SOL_018.meta,
              source,
              line,
              "Raw ecrecover() returns address(0) on malformed signatures and is susceptible to signature malleability; no address(0) check was detected.",
              { contractName: contract.name, functionName: fn.name }
            )
          );
        }
      }
      const sdMatch = /\bselfdestruct\s*\(/.exec(fn.cleanBody);
      if (sdMatch) {
        const line = lineOfIndexInBody(fn, sdMatch.index);
        findings.push(
          makeFinding(
            SOL_018.meta,
            source,
            line,
            "Uses deprecated selfdestruct() (EIP-6780 restricted bytecode deletion post-Cancun), which can break contract lifecycle assumptions.",
            { contractName: contract.name, functionName: fn.name }
          )
        );
      }
    });
    return findings;
  }
};

export const SECURITY_RULES: SecurityRule[] = [
  SOL_001,
  SOL_002,
  SOL_003,
  SOL_004,
  SOL_005,
  SOL_006,
  SOL_007,
  SOL_008,
  SOL_009,
  SOL_010,
  SOL_011,
  SOL_012,
  SOL_013,
  SOL_014,
  SOL_015,
  SOL_016,
  SOL_017,
  SOL_018
];

export function listRuleMetadata(): RuleMetadata[] {
  return SECURITY_RULES.map((r) => r.meta);
}
