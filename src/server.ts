import { createRequire } from "node:module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { SuricataConfig } from "./config.js";
import { QueryEngine } from "./query/engine.js";
import { applyToolPolicy, boundSdkToolErrors } from "./tool-policy.js";
import { registerAlertTools } from "./tools/alerts.js";
import { registerFlowTools } from "./tools/flows.js";
import { registerDnsTools } from "./tools/dns.js";
import { registerHttpTools } from "./tools/http.js";
import { registerTlsTools } from "./tools/tls.js";
import { registerFileTools } from "./tools/files.js";
import { registerSshTools } from "./tools/ssh.js";
import { registerAnomalyTools } from "./tools/anomalies.js";
import { registerRuleTools } from "./tools/rules.js";
import { registerStatsTools } from "./tools/stats.js";
import { registerInvestigationTools } from "./tools/investigation.js";
import { registerBeaconingTools } from "./analytics/beaconing.js";
import { registerDgaDetectionTools } from "./analytics/dns_entropy.js";
import { registerExfiltrationTools } from "./analytics/exfiltration.js";
import { registerLateralMovementTools } from "./analytics/lateral.js";
import { registerSocketTools } from "./socket/client.js";
import { registerZeekTools } from "./tools/zeek.js";
import { registerPcapTools } from "./tools/pcap.js";
import { registerThreatIntelTools } from "./tools/threatintel.js";
import { registerCorrelationTools } from "./tools/correlation.js";
import { registerResources } from "./resources.js";
import { registerPrompts } from "./prompts.js";

export const { version } = createRequire(import.meta.url)("../package.json") as {
  version: string;
};

/** Register every tool on `server`. Split out so tests can audit the full tool set. */
export function registerAllTools(
  server: McpServer,
  engine: QueryEngine,
  config: SuricataConfig,
): void {
  // Alert analysis
  registerAlertTools(server, engine);

  // Flow analysis
  registerFlowTools(server, engine);
  registerBeaconingTools(server, engine);

  // Protocol analysis
  registerDnsTools(server, engine);
  registerHttpTools(server, engine);
  registerTlsTools(server, engine);
  registerSshTools(server, engine);

  // File and anomaly analysis
  registerFileTools(server, engine);
  registerAnomalyTools(server, engine);

  // Rule management
  registerRuleTools(server, config);

  // Engine stats
  registerStatsTools(server, engine);

  // Cross-type investigation
  registerInvestigationTools(server, engine);

  // Advanced analytics
  registerDgaDetectionTools(server, engine);
  registerExfiltrationTools(server, engine);
  registerLateralMovementTools(server, engine);

  // Zeek integration
  registerZeekTools(server, config);

  // PCAP management
  registerPcapTools(server, config);

  // Threat intel (MISP + TheHive)
  registerThreatIntelTools(server, config);

  // Cross-correlation (Suricata + Zeek)
  registerCorrelationTools(server, engine, config);

  // Live commands via Unix socket
  registerSocketTools(server, config);
}

export function createServer(config: SuricataConfig): McpServer {
  const server = applyToolPolicy(
    new McpServer({
      name: "suricata-mcp",
      version,
      description:
        "MCP server for Suricata IDS/IPS and Zeek NSM log analysis, threat hunting, and incident response",
    }),
  );
  const engine = new QueryEngine(config);
  boundSdkToolErrors(server);
  registerAllTools(server, engine, config);

  // Resources and prompts
  registerResources(server, engine, config);
  registerPrompts(server);
  return server;
}
