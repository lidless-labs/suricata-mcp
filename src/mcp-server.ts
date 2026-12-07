import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { getConfig, type SuricataConfig } from "./config.js";
import { httpEnabled, startHttp } from "./http-transport.js";
import { createServer } from "./server.js";

export { version } from "./server.js";

export async function serveMcp(config: SuricataConfig = getConfig()): Promise<void> {
  if (httpEnabled()) {
    const handle = await startHttp(() => createServer(config), config);
    const shutdown = () => {
      process.off("SIGTERM", shutdown);
      process.off("SIGINT", shutdown);
      void handle.close().catch(() => {
        process.exitCode = 1;
      });
    };
    process.on("SIGTERM", shutdown);
    process.on("SIGINT", shutdown);
    console.error(`suricata-mcp HTTP listening on ${handle.url}`);
    return;
  }

  const server = createServer(config);
  // Keep the documented 10 MiB stdio input limit explicit across SDK updates.
  const transport = new StdioServerTransport(undefined, undefined, {
    maxBufferSize: 10 * 1024 * 1024,
  });
  // Strip the draft-07 `$schema` the MCP SDK stamps on tool schemas; Anthropic
  // rejects it ("must match JSON Schema draft 2020-12") when the full tool set
  // is sent, e.g. on subagent spawns. Intercept tools/list output here.
  const __send = transport.send.bind(transport);
  (transport as any).send = (message: any) => {
    const tools = message?.result?.tools;
    if (Array.isArray(tools)) {
      for (const t of tools) {
        if (t?.inputSchema) delete t.inputSchema.$schema;
        if (t?.outputSchema) delete t.outputSchema.$schema;
      }
    }
    return __send(message);
  };
  await server.connect(transport);
}

export async function startMcp(): Promise<void> {
  try {
    await serveMcp();
  } catch (error) {
    console.error("Fatal error:", error);
    process.exit(1);
  }
}
