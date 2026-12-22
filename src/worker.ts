import { handleFetchRequest, type FetchHandlerEnv } from "./fetch-handler.ts";

export interface WorkerEnv extends FetchHandlerEnv {
  PUBLIC_BASE_URL?: string;
  PAY_TO_ADDRESS?: string;
  X402_PAY_TO?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH_HEADER?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  X402_ICON_URL?: string;
  X402_AUTO_SETTLE?: string;
  PRICE_SCAN_FULL_USDC_ATOMIC?: string;
  UPSTREAM_TIMEOUT_MS?: string;
}

export { handleFetchRequest };

export default {
  async fetch(request: Request, env: WorkerEnv = {}): Promise<Response> {
    return handleFetchRequest(request, env);
  }
};
