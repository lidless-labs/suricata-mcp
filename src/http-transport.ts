import {
  createStreamableHttpServer,
  isLoopbackHost,
  MIN_TOKEN_LENGTH,
  type StreamableHttpHandle,
} from "@lidless-labs/effect-operator-kit/streamable-http";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { SuricataConfig } from "./config.js";

import { TOOL_DEADLINE_MS } from "./call-budget.js";

export const HTTP_ENV_PREFIX = "SURICATA_MCP_HTTP";
const DEFAULT_HTTP_PORT = 3121;

/** True only when the operator explicitly opted in with SURICATA_MCP_HTTP=1. */
export function httpEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[HTTP_ENV_PREFIX] === "1";
}

/**
 * Start the opt-in Streamable HTTP transport. It refuses to start unless the
 * bind address is loopback and a bearer token of at least 32 characters is set.
 * Stdio stays the default; this never widens the mutation gates.
 */
export async function startHttp(
  createServer: () => McpServer,
  config: SuricataConfig,
  env: NodeJS.ProcessEnv = process.env,
): Promise<StreamableHttpHandle> {
  const host = env[`${HTTP_ENV_PREFIX}_HOST`]?.trim() || "127.0.0.1";
  if (!isLoopbackHost(host)) {
    throw new Error(`${HTTP_ENV_PREFIX}_HOST must be a loopback address; refusing to bind ${host}`);
  }
  const token = env[`${HTTP_ENV_PREFIX}_TOKEN`]?.trim() ?? "";
  if (token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`${HTTP_ENV_PREFIX}_TOKEN must be set to a bearer token of at least ${MIN_TOKEN_LENGTH} characters`);
  }
  // Match the URL parser's IPv6 spelling when the kit checks the Host header.
  const bindHost = host.includes(":")
    ? new URL(`http://[${host.replace(/^\[|\]$/g, "")}]`).hostname
    : host.toLowerCase() === "localhost" ? "127.0.0.1" : host;
  return createStreamableHttpServer({
    name: "suricata-mcp",
    envPrefix: HTTP_ENV_PREFIX,
    env: { [`${HTTP_ENV_PREFIX}_PORT`]: env[`${HTTP_ENV_PREFIX}_PORT`] },
    host: bindHost,
    token,
    defaultPort: DEFAULT_HTTP_PORT,
    requestProfile: "strict",
    postTimeoutMs: TOOL_DEADLINE_MS,
    // The MCP token must never double as an upstream credential.
    distinctFrom: [config.mispApiKey, config.thehiveApiKey].filter(
      (value): value is string => typeof value === "string" && value.length > 0,
    ),
    createServer,
  });
}
