import type { ParsedContract, ParsedFunction, ParsedSource } from "../types.ts";

export function stripCommentsAndStrings(raw: string): string {
  const chars = Array.from(raw);
  const out: string[] = new Array(chars.length);
  let i = 0;
  const n = chars.length;

  while (i < n) {
    const ch = chars[i];
    const next = i + 1 < n ? chars[i + 1] : "";

    // Single-line comment
    if (ch === "/" && next === "/") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < n && chars[i] !== "\n") {
        out[i] = " ";
        i++;
      }
      continue;
    }

    // Multi-line comment
    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < n) {
        if (chars[i] === "*" && i + 1 < n && chars[i + 1] === "/") {
          out[i] = " ";
          out[i + 1] = " ";
          i += 2;
          break;
        }
        out[i] = chars[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    // Double or single quoted string literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out[i] = quote;
      i++;
      while (i < n) {
        if (chars[i] === "\\" && i + 1 < n) {
          out[i] = " ";
          out[i + 1] = chars[i + 1] === "\n" ? "\n" : " ";
          i += 2;
          continue;
        }
        if (chars[i] === quote) {
          out[i] = quote;
          i++;
          break;
        }
        out[i] = chars[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    out[i] = ch;
    i++;
  }

  return out.join("");
}

function buildLineStarts(text: string): number[] {
  const starts: number[] = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}

export function offsetToLine(lineStarts: number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

function findMatchingDelimiter(text: string, openIndex: number, openChar: string, closeChar: string): number {
  let depth = 0;
  for (let i = openIndex; i < text.length; i++) {
    const ch = text[i];
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

const SOLIDITY_KEYWORDS = new Set([
  "public",
  "external",
  "internal",
  "private",
  "pure",
  "view",
  "payable",
  "virtual",
  "override",
  "returns",
  "memory",
  "calldata",
  "storage",
  "constant",
  "immutable"
]);

function parseHeaderQualifiers(headerTail: string): {
  visibility: ParsedFunction["visibility"];
  mutability: ParsedFunction["mutability"];
  modifiers: string[];
} {
  // Strip returns(...) clause so return types aren't mistaken for modifiers
  const withoutReturns = headerTail.replace(/\breturns\s*\([^)]*\)/g, " ");
  // Strip modifier arguments (...)
  const withoutArgs = withoutReturns.replace(/\([^)]*\)/g, " ");

  let visibility: ParsedFunction["visibility"] = "default";
  if (/\bexternal\b/.test(withoutArgs)) visibility = "external";
  else if (/\bpublic\b/.test(withoutArgs)) visibility = "public";
  else if (/\binternal\b/.test(withoutArgs)) visibility = "internal";
  else if (/\bprivate\b/.test(withoutArgs)) visibility = "private";

  let mutability: ParsedFunction["mutability"] = "nonpayable";
  if (/\bpure\b/.test(withoutArgs)) mutability = "pure";
  else if (/\bview\b/.test(withoutArgs)) mutability = "view";
  else if (/\bpayable\b/.test(withoutArgs)) mutability = "payable";

  const modifiers: string[] = [];
  const identRegex = /\b([A-Za-z_][A-Za-z0-9_]*)\b/g;
  let match: RegExpExecArray | null;
  while ((match = identRegex.exec(withoutArgs)) !== null) {
    const token = match[1];
    if (!SOLIDITY_KEYWORDS.has(token)) {
      modifiers.push(token);
    }
  }

  return { visibility, mutability, modifiers };
}

function extractStateVariables(cleanContractBody: string): string[] {
  const vars: string[] = [];
  let depth = 0;
  let stmtStart = 0;

  for (let i = 0; i < cleanContractBody.length; i++) {
    const ch = cleanContractBody[i];
    if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth = Math.max(0, depth - 1);
      if (depth === 0) stmtStart = i + 1;
    } else if (ch === ";" && depth === 0) {
      const stmt = cleanContractBody.slice(stmtStart, i).trim();
      stmtStart = i + 1;
      if (!stmt) continue;
      if (/^(event|error|using|struct|enum|type|modifier|function|constructor|receive|fallback|pragma|import)\b/.test(stmt)) {
        continue;
      }
      if (/\b(constant|immutable)\b/.test(stmt)) {
        continue;
      }
      const lhs = stmt.split(/(?<![=!<>])=(?![=>])/)[0].trim();
      const m = lhs.match(/([A-Za-z_][A-Za-z0-9_]*)\s*$/);
      if (m && !SOLIDITY_KEYWORDS.has(m[1])) {
        vars.push(m[1]);
      }
    }
  }

  return Array.from(new Set(vars));
}

function extractFunctions(
  raw: string,
  clean: string,
  lineStarts: number[],
  contractName: string,
  contractKind: ParsedContract["kind"],
  bodyOpenOffset: number,
  bodyCloseOffset: number
): ParsedFunction[] {
  const functions: ParsedFunction[] = [];
  let depth = 0;
  let i = bodyOpenOffset + 1;

  while (i < bodyCloseOffset) {
    const ch = clean[i];
    if (ch === "{") {
      depth++;
      i++;
      continue;
    }
    if (ch === "}") {
      depth = Math.max(0, depth - 1);
      i++;
      continue;
    }

    if (depth === 0) {
      const slice = clean.slice(i, Math.min(bodyCloseOffset, i + 120));
      const fnMatch = slice.match(/^(?:(function)\s+([A-Za-z_][A-Za-z0-9_]*)?|(constructor|receive|fallback))\s*\(/);
      if (fnMatch) {
        const prevChar = i > 0 ? clean[i - 1] : " ";
        if (!/[A-Za-z0-9_$]/.test(prevChar)) {
          const name = fnMatch[1] ? (fnMatch[2] || "fallback") : fnMatch[3];
          const parenOpen = clean.indexOf("(", i);
          const parenClose = findMatchingDelimiter(clean, parenOpen, "(", ")");
          if (parenClose !== -1 && parenClose < bodyCloseOffset) {
            // Find either '{' or ';' after parameter list
            let cursor = parenClose + 1;
            let openBrace = -1;
            let semi = -1;
            while (cursor < bodyCloseOffset) {
              if (clean[cursor] === "{") {
                openBrace = cursor;
                break;
              }
              if (clean[cursor] === ";") {
                semi = cursor;
                break;
              }
              cursor++;
            }

            const headerEnd = openBrace !== -1 ? openBrace : semi;
            if (headerEnd !== -1) {
              const params = raw.slice(parenOpen + 1, parenClose).trim();
              const headerTail = clean.slice(parenClose + 1, headerEnd);
              const { visibility, mutability, modifiers } = parseHeaderQualifiers(headerTail);
              const signature = raw.slice(i, headerEnd).replace(/\s+/g, " ").trim();
              const startLine = offsetToLine(lineStarts, i);

              if (openBrace !== -1) {
                const closeBrace = findMatchingDelimiter(clean, openBrace, "{", "}");
                if (closeBrace !== -1 && closeBrace <= bodyCloseOffset) {
                  const endLine = offsetToLine(lineStarts, closeBrace);
                  const bodyStartLine = offsetToLine(lineStarts, openBrace);
                  functions.push({
                    name,
                    contractName,
                    contractKind,
                    visibility,
                    mutability,
                    modifiers,
                    signature,
                    params,
                    startLine,
                    endLine,
                    bodyStartLine,
                    body: raw.slice(openBrace + 1, closeBrace),
                    cleanBody: clean.slice(openBrace + 1, closeBrace),
                    hasBody: true
                  });
                  i = closeBrace + 1;
                  continue;
                }
              } else {
                const endLine = offsetToLine(lineStarts, semi);
                functions.push({
                  name,
                  contractName,
                  contractKind,
                  visibility,
                  mutability,
                  modifiers,
                  signature,
                  params,
                  startLine,
                  endLine,
                  bodyStartLine: startLine,
                  body: "",
                  cleanBody: "",
                  hasBody: false
                });
                i = semi + 1;
                continue;
              }
            }
          }
        }
      }
    }
    i++;
  }

  return functions;
}

export function parseSoliditySource(raw: string): ParsedSource {
  const clean = stripCommentsAndStrings(raw);
  const lineStarts = buildLineStarts(raw);
  const lines = raw.split("\n");
  const cleanLines = clean.split("\n");

  const pragmaMatch = clean.match(/pragma\s+solidity\s+([^;]+);/);
  const pragmaVersion = pragmaMatch ? pragmaMatch[1].trim() : null;
  const pragmaLine = pragmaMatch && pragmaMatch.index !== undefined
    ? offsetToLine(lineStarts, pragmaMatch.index)
    : null;

  const contracts: ParsedContract[] = [];
  const contractRegex = /\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)[^{;]*\{/g;
  let match: RegExpExecArray | null;

  while ((match = contractRegex.exec(clean)) !== null) {
    const rawKind = match[1].replace(/\s+/g, " ").trim();
    const kind: ParsedContract["kind"] =
      rawKind === "abstract contract"
        ? "abstract"
        : (rawKind as ParsedContract["kind"]);
    const name = match[2];
    const openBrace = match.index + match[0].length - 1;
    const closeBrace = findMatchingDelimiter(clean, openBrace, "{", "}");
    if (closeBrace === -1) continue;

    const cleanContractBody = clean.slice(openBrace + 1, closeBrace);
    const stateVariables = extractStateVariables(cleanContractBody);
    const functions = extractFunctions(
      raw,
      clean,
      lineStarts,
      name,
      kind,
      openBrace,
      closeBrace
    );

    contracts.push({
      name,
      kind,
      startLine: offsetToLine(lineStarts, match.index),
      endLine: offsetToLine(lineStarts, closeBrace),
      stateVariables,
      functions,
      cleanBody: cleanContractBody
    });

    contractRegex.lastIndex = closeBrace + 1;
  }

  return {
    raw,
    clean,
    lines,
    cleanLines,
    pragmaVersion,
    pragmaLine,
    contracts
  };
}
