#!/usr/bin/env node
import readline from "node:readline";
import { loadConfig } from "./config.ts";
import { createMcpHandler } from "./mcp-handler.ts";
import { PaymentReplayCache } from "./x402/protocol.ts";

const config = loadConfig();
const replayCache = new PaymentReplayCache();
const handler = createMcpHandler({ config, replayCache });

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
    );
    return;
  }

  const response = await handler.handlePayload(parsed, config.publicBaseUrl);
  if (response !== null) {
    process.stdout.write(JSON.stringify(response) + "\n");
  }
});
