import { getCallBudget } from "../call-budget.js";
import { externalJson, externalText, externalDescription, UPSTREAM_LIMITS } from "../external.js";
import { createConnection } from "node:net";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { SuricataConfig } from "../config.js";
import { checkMutationAllowed } from "../tools/mutation.js";

type SocketReply = Record<string, unknown>;

// Read-only local socket commands: uptime, ruleset-stats, ruleset-failed-rules, and dump-counters.
function registerReadOnlyCommand(
  server: McpServer,
  config: SuricataConfig,
  name: string,
  description: string,
  command: string,
  outputField?: string,
): void {
  server.tool(name, externalDescription(description), {},
    async () => {
      try {
        if (!config.unixSocket) {
          return { content: [{ type: "text" as const, text: "Unix socket not configured. Set SURICATA_UNIX_SOCKET." }], isError: true };
        }
        const response = await sendCommand(config.unixSocket, command);
        const output = outputField
          ? { status: "success", [outputField]: response.message }
          : { status: "success", response };
        return { content: [{ type: "text" as const, text: externalJson(output, null, 2) }] };
      } catch (error) {
        return { content: [{ type: "text" as const, text: externalText(`Error running ${command}: ${error}`) }], isError: true };
      }
    });
}

function sendCommand(
  socketPath: string,
  command: string,
  args?: Record<string, string>,
): Promise<SocketReply> {
  const budget = getCallBudget();
  const signal = budget?.signal;
  return new Promise((resolve, reject) => {
    let socket: ReturnType<typeof createConnection>;
    try { socket = createConnection(socketPath); }
    catch { reject(new Error("Socket command failed")); return; }

    const buffer = Buffer.alloc(UPSTREAM_LIMITS.bytes);
    let bytes = 0;
    let totalBytes = 0;
    let fragments = 0;
    let phase: "handshake" | "command" = "handshake";
    let settled = false;
    let reloadSubmitted = false;
    const finish = (error?: string, reply?: SocketReply, confirmed = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.removeListener("connect", onConnect);
      socket.removeListener("data", onData);
      socket.removeListener("end", onEnd);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket.destroy();
      if (error) {
        const outcome = reloadSubmitted && !confirmed ? "; reload outcome unconfirmed" : "";
        reject(new Error(error + outcome));
      }
      else resolve(reply!);
    };
    const onAbort = () => finish("Socket command interrupted");
    const canProceed = () => {
      try { budget?.check(); }
      catch { onAbort(); return false; }
      return !settled;
    };
    const writeCommand = () => {
      if (!canProceed()) return;
      const message = args ? { command, arguments: args } : { command };
      const serialized = `${JSON.stringify(message)}\n`;
      if (!canProceed()) return;
      reloadSubmitted = command === "reload-rules";
      try { socket.write(serialized); }
      catch { finish("Socket command failed"); }
    };
    const onConnect = () => {
      if (!canProceed()) return;
      try { socket.write('{"version":"0.2"}\n'); }
      catch { finish("Socket command failed"); }
    };
    const onFrame = () => {
      if (bytes === 0 || !canProceed()) return;
      const frame = buffer.toString("utf8", 0, bytes).trim();
      bytes = 0;
      if (!frame) return;
      let reply: unknown;
      try { reply = JSON.parse(frame); }
      catch { finish("Socket returned invalid JSON"); return; }
      if (reply === null || typeof reply !== "object" || Array.isArray(reply)) {
        finish("Socket returned invalid JSON");
        return;
      }
      const response = reply as SocketReply;
      if (phase === "handshake") {
        if (response.return !== "OK") { finish("Socket handshake rejected"); return; }
        phase = "command";
        writeCommand();
        return;
      }
      if (response.return !== "OK") {
        const message = typeof response.message === "string" ? `: ${response.message}` : "";
        finish(response.return === "NOK" ? `Socket command returned NOK${message}` : "Socket returned a non-OK response", undefined, response.return === "NOK");
        return;
      }
      finish(undefined, response);
    };
    const onData = (chunk: Buffer) => {
      if (!canProceed()) return;
      const totalByteLimit = UPSTREAM_LIMITS.bytes * 2;
      if (++fragments > UPSTREAM_LIMITS.fragments || chunk.byteLength > totalByteLimit - totalBytes) {
        finish("Socket response exceeds upstream byte or fragment budget");
        return;
      }
      totalBytes += chunk.byteLength;
      for (const byte of chunk) {
        if (byte === 0x0a) {
          onFrame();
          if (settled) return;
        } else {
          if (bytes >= buffer.length) {
            finish("Socket response exceeds upstream byte or fragment budget");
            return;
          }
          buffer[bytes++] = byte;
        }
      }
    };
    const onEnd = () => finish("Socket closed before response completed");
    const onError = (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") finish("Socket missing");
      else if (error.code === "EACCES" || error.code === "EPERM") finish("Socket permission denied");
      else finish("Socket command failed");
    };
    const onClose = () => finish("Socket closed before response completed");
    const onTimeout = () => finish("Socket command timed out");
    const timer = setTimeout(onTimeout, 10000);
    socket.once("connect", onConnect);
    socket.on("data", onData);
    socket.once("end", onEnd);
    socket.once("error", onError);
    socket.once("close", onClose);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function registerSocketTools(
  server: McpServer,
  config: SuricataConfig,
): void {
  server.tool(
    "suricata_reload_rules",
    externalDescription("Trigger a live rule reload via Suricata Unix socket (requires SURICATA_ALLOW_MUTATION=1 and confirm:true)"),
    { confirm: z.boolean().optional().describe("Must be true to reload rules") },
    async (args) => {
      try {
        const gate = checkMutationAllowed(config, args, "reload Suricata rules");
        if (!gate.allowed) return gate.response;
        if (!config.unixSocket) {
          return {
            content: [{ type: "text" as const, text: "Unix socket not configured. Set SURICATA_UNIX_SOCKET." }],
            isError: true,
          };
        }

        const result = await sendCommand(config.unixSocket, "reload-rules");
        return {
          content: [{ type: "text" as const, text: externalJson({ status: "success", response: result }, null, 2) }],
        };
      } catch (error) {
        return {
          content: [{ type: "text" as const, text: externalText(`Error reloading rules: ${error}`) }],
          isError: true,
        };
      }
    },
  );

  server.tool(
    "suricata_iface_stat",
    externalDescription("Get interface capture statistics from Suricata"),
    {
      iface: z.string().optional().describe("Interface name (e.g., eth0)"),
    },
    async (args) => {
      try {
        if (!config.unixSocket) {
          return {
            content: [{ type: "text" as const, text: "Unix socket not configured. Set SURICATA_UNIX_SOCKET." }],
            isError: true,
          };
        }

        const cmdArgs = args.iface ? { iface: args.iface } : undefined;
        const result = await sendCommand(config.unixSocket, "iface-stat", cmdArgs);
        return {
          content: [{ type: "text" as const, text: externalJson({ status: "success", response: result }, null, 2) }],
        };
      } catch (error) {
        return {
          content: [{ type: "text" as const, text: externalText(`Error getting interface stats: ${error}`) }],
          isError: true,
        };
      }
    },
  );

  registerReadOnlyCommand(server, config, "suricata_uptime", "Get Suricata engine uptime", "uptime");
  registerReadOnlyCommand(server, config, "suricata_ruleset_stats", "Get loaded and failed Suricata ruleset statistics", "ruleset-stats");
  registerReadOnlyCommand(server, config, "suricata_ruleset_failed_rules", "List Suricata rules that failed to load; rule text is untrusted", "ruleset-failed-rules", "failedRules");
  registerReadOnlyCommand(server, config, "suricata_dump_counters", "Get Suricata performance counters", "dump-counters", "counters");
}
