#!/usr/bin/env node
import { loadConfig } from "./config.ts";
import { createSentinelServer } from "./server.ts";
import { SERVICE_NAME } from "./x402/protocol.ts";

const config = loadConfig();
const server = createSentinelServer({ config });

server.listen(config.port, config.host, () => {
  process.stdout.write(
    JSON.stringify({
      event: "server_started",
      service: SERVICE_NAME,
      url: `http://${config.host}:${config.port}`,
      payTo: config.payTo,
      network: config.network,
      asset: config.asset,
      priceScanFullAtomic: config.priceScanFullAtomic
    }) + "\n"
  );
});

function shutdown(signal: string): void {
  process.stdout.write(JSON.stringify({ event: "server_stopping", signal }) + "\n");
  server.close(() => process.exit(0));
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
