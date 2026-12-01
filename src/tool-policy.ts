import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  annotationsForTier,
  boundResult,
  type AnnotationOptions,
  type ToolAnnotations,
  type ToolTier,
} from "@lidless-labs/effect-operator-kit";

/**
 * Executor v2 prompts only for `destructiveHint === true`, refuses results over
 * 100,000 bytes, and gives a tool call 60 seconds. This module is the single
 * place that declares each tool's tier and applies the output and time bounds.
 * It does not change the `SURICATA_ALLOW_MUTATION` + `confirm: true` gates,
 * which stay inside the tool handlers.
 */

/** Default per-call deadline, below Executor's 60 second limit. */
export const TOOL_DEADLINE_MS = 55_000;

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

/** Per-tool options. MISP and TheHive reach an external service. */
const TOOL_OPTIONS: Readonly<Record<string, AnnotationOptions>> = {
  suricata_reload_rules: { openWorld: true },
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

/** Cap the output below Executor's limit and stop waiting after the deadline. */
export function boundHandler<A extends unknown[]>(
  handler: (...args: A) => Promise<ToolResult> | ToolResult,
  deadlineMs: number = TOOL_DEADLINE_MS,
): (...args: A) => Promise<ToolResult> {
  return async (...args: A) => {
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<ToolResult>((resolve) => {
      timer = setTimeout(() => resolve({
        content: [{
          type: "text",
          text: `Tool call exceeded the ${Math.round(deadlineMs / 1000)} second limit and was abandoned. Narrow the query and retry.`,
        }],
        isError: true,
      }), deadlineMs);
    });
    try {
      return boundResult(await Promise.race([Promise.resolve(handler(...args)), deadline]));
    } finally {
      clearTimeout(timer);
    }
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
    return register(name, description, schema, annotationsFor(name), boundHandler(handler, deadlineMs));
  };
  return server;
}
