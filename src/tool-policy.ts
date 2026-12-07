import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  annotationsForTier,
  boundResult,
  DEFAULT_MAX_OUTPUT_BYTES,
  type AnnotationOptions,
  type ToolAnnotations,
  type ToolTier,
} from "@lidless-labs/effect-operator-kit";

import { runToolCall, TOOL_DEADLINE_MS } from "./call-budget.js";

/**
 * Executor v2 prompts only for `destructiveHint === true`, refuses results over
 * 100,000 bytes, and gives a tool call 60 seconds. This module is the single
 * place that declares each tool's tier and applies the output and time bounds.
 * It does not change the `SURICATA_ALLOW_MUTATION` + `confirm: true` gates,
 * which stay inside the tool handlers.
 */

/** Every registered tool must appear here; an unlisted tool fails registration. */
export const TOOL_TIERS: Readonly<Record<string, ToolTier>> = {
  // Alerts, flows, protocol queries, analytics (read stored EVE data)
  suricata_query_alerts: "read",
  suricata_alert_summary: "read",
  suricata_top_alerts: "read",
  suricata_alert_timeline: "read",
  suricata_query_flows: "read",
  suricata_flow_summary: "read",
  suricata_beaconing_detection: "read",
  suricata_query_dns: "read",
  suricata_query_http: "read",
  suricata_query_tls: "read",
  suricata_query_ssh: "read",
  suricata_query_fileinfo: "read",
  suricata_query_anomalies: "read",
  suricata_engine_stats: "read",
  suricata_investigate_host: "read",
  suricata_investigate_alert: "read",
  suricata_dga_detection: "read",
  suricata_exfiltration_detection: "read",
  suricata_lateral_movement_detection: "read",
  // Rules
  suricata_search_rules: "read",
  suricata_rule_stats: "read",
  suricata_create_rule: "destructive",
  suricata_toggle_rule: "destructive",
  suricata_reload_rules_docker: "destructive",
  // Zeek and correlation (read stored logs)
  zeek_query_connections: "read",
  zeek_query_dns: "read",
  zeek_query_http: "read",
  zeek_query_ssl: "read",
  zeek_query_files: "read",
  zeek_query_ssh: "read",
  zeek_query_weird: "read",
  zeek_connection_summary: "read",
  correlate_alert_with_zeek: "read",
  // Local Suricata socket
  suricata_reload_rules: "destructive",
  suricata_iface_stat: "read",
  suricata_uptime: "read",
  suricata_ruleset_stats: "read",
  suricata_ruleset_failed_rules: "read",
  suricata_dump_counters: "read",
  // PCAP files and offline replay
  pcap_list: "read",
  pcap_replay_suricata: "destructive",
  pcap_replay_zeek: "destructive",
  // Threat intel
  misp_search_ioc: "read",
  thehive_create_case: "destructive",
  thehive_create_alert: "destructive",
};

/** Per-tool options for calls that can reach a live or external service. */
const TOOL_OPTIONS: Readonly<Record<string, AnnotationOptions>> = {
  suricata_reload_rules: { openWorld: true },
  suricata_reload_rules_docker: { openWorld: true },
  misp_search_ioc: { openWorld: true },
  thehive_create_case: { openWorld: true },
  thehive_create_alert: { openWorld: true },
};

export function annotationsFor(name: string): ToolAnnotations {
  if (!Object.hasOwn(TOOL_TIERS, name)) {
    throw new Error(`Tool "${name}" has no tier in src/tool-policy.ts`);
  }
  return annotationsForTier(TOOL_TIERS[name]!, TOOL_OPTIONS[name]);
}

type ToolResult = {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
};

/** SDK argument validation can return an error before reaching the tool callback. */
export function boundSdkToolErrors({ server }: McpServer): void {
  const register = server.setRequestHandler.bind(server);
  server.setRequestHandler = (schema, handler) => {
    if (!Object.is(schema, CallToolRequestSchema)) return register(schema, handler);
    return register(schema, async (request, extra) => {
      const result = await handler(request, extra);
      if ("isError" in result && result.isError === true &&
          "content" in result && Array.isArray(result.content) &&
          result.content.every((block) => block?.type === "text" && typeof block.text === "string")) {
        return boundResult(result as ToolResult, DEFAULT_MAX_OUTPUT_BYTES);
      }
      return result;
    });
  };
}

/** Bound the serialized result before the call budget ends. */
export function boundHandler<A extends unknown[]>(
  handler: (...args: A) => Promise<ToolResult> | ToolResult,
  deadlineMs: number = TOOL_DEADLINE_MS,
  destructive = false,
): (...args: A) => Promise<ToolResult> {
  return async (...args: A) => {
    const extra = args.at(-1) as { signal?: AbortSignal } | undefined;
    return runToolCall<ToolResult>(
      deadlineMs,
      extra?.signal,
      async (budget) => {
        const result = await handler(...args);
        budget.check();
        const bounded = boundResult(result, DEFAULT_MAX_OUTPUT_BYTES);
        budget.check();
        return bounded;
      },
      () => ({
        content: [{
          type: "text",
          text: destructive
            ? "Tool call interrupted by cancellation or deadline. If a change was submitted, verify its outcome before retrying."
            : "Tool call interrupted by cancellation or deadline. Narrow the request before retrying.",
        }],
        isError: true,
      }),
    );
  };
}

/**
 * Make `server.tool(name, description, schema, handler)` declare annotations
 * from the tier table and bound each handler. Tool modules stay unaware of it.
 */
export function applyToolPolicy(server: McpServer, deadlineMs: number = TOOL_DEADLINE_MS): McpServer {
  const register = server.tool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { tool: (...args: unknown[]) => unknown }).tool = (...args) => {
    const [name, description, schema, handler, ...extra] = args as [
      string, string, unknown, (...a: unknown[]) => Promise<ToolResult>, ...unknown[]
    ];
    if (typeof handler !== "function" || extra.length > 0) {
      throw new Error(`Tool "${name}": register with (name, description, schema, handler); annotations come from tool-policy`);
    }
    return register(name, description, schema, annotationsFor(name), boundHandler(handler, deadlineMs, TOOL_TIERS[name] === "destructive"));
  };
  return server;
}
