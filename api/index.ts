import { handleFetchRequest, type FetchHandlerEnv } from "../src/fetch-handler.ts";

function getRuntimeEnv(): FetchHandlerEnv {
  const proc = (globalThis as { process?: { env?: FetchHandlerEnv } }).process;
  return proc?.env ?? {};
}

async function handler(request: Request): Promise<Response> {
  return handleFetchRequest(request, getRuntimeEnv());
}

export const GET = handler;
export const POST = handler;
export const OPTIONS = handler;
export const HEAD = handler;
export const PUT = handler;
export const PATCH = handler;
export const DELETE = handler;

export default {
  fetch: handler
};
