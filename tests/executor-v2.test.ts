import { PassThrough } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ReadBuffer, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { z } from "zod";
import { createStreamableHttpServer, getStreamableHttpPostBudget } from "@lidless-labs/effect-operator-kit/streamable-http";
import { checkCall } from "../src/call-budget.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  assertNoDrift,
  assertToolAnnotations,
  recordToolAnnotations,
} from "@lidless-labs/effect-operator-kit";
import type { SuricataConfig } from "../src/config.js";
import { externalJson } from "../src/external.js";
import { QueryEngine } from "../src/query/engine.js";
import { createServer, registerAllTools } from "../src/server.js";
import { TOOL_TIERS, annotationsFor, applyToolPolicy, boundHandler } from "../src/tool-policy.js";
import { httpEnabled, startHttp } from "../src/http-transport.js";

const baseConfig = (over: Partial<SuricataConfig> = {}): SuricataConfig => ({
  evePath: "/nonexistent/eve.json",
  eveArchiveDir: "/nonexistent/",
  rulesDir: null,
  maxResults: 1000,
  unixSocket: null,
  zeekLogsDir: null,
  zeekLogFormat: "auto",
  pcapDir: null,
  mispUrl: null,
  mispApiKey: null,
  thehiveUrl: null,
  thehiveApiKey: null,
  allowMutation: false,
  ...over,
});

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

describe("annotation coverage", () => {
  const recorded = () => {
    const config = baseConfig();
    const { server, tools } = recordToolAnnotations();
    // Same wrapper the real server uses, recording what it passes to the SDK.
    applyToolPolicy(server as unknown as McpServer);
    registerAllTools(server as unknown as McpServer, new QueryEngine(config), config);
    return tools;
  };

  it("annotates every registered tool and the tier table has no drift", () => {
    const tools = recorded();
    expect(tools.size).toBe(45);
    assertNoDrift(tools.keys(), TOOL_TIERS);
    assertToolAnnotations(tools);
  });

  it("marks writes, reloads and replays destructive, and reads read-only", () => {
    const tools = recorded();
    for (const name of [
      "suricata_create_rule", "suricata_toggle_rule", "suricata_reload_rules",
      "suricata_reload_rules_docker", "pcap_replay_suricata", "pcap_replay_zeek",
      "thehive_create_case", "thehive_create_alert",
    ]) {
      expect(tools.get(name), name).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    }
    for (const name of ["thehive_create_case", "thehive_create_alert"]) {
      expect(tools.get(name)?.openWorldHint).toBe(true);
    }
    for (const [name, tier] of Object.entries(TOOL_TIERS)) {
      if (tier === "read") expect(tools.get(name), name).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    }
  });

  it("refuses to register a tool with no tier or with its own annotations", () => {
    const server = applyToolPolicy(new McpServer({ name: "t", version: "0" }));
    expect(() => server.tool("brand_new_tool", "x", {}, async () => ({ content: [] }))).toThrow(/no tier/);
    expect(() => annotationsFor("constructor")).toThrow(/no tier/);
    expect(() => (server.tool as any)("suricata_uptime", "x", {}, { readOnlyHint: false }, async () => ({ content: [] }))).toThrow(/annotations come from/);
  });
});

describe("bounded output and deadline", () => {
  it.each(["stdio", "HTTP"])("bounds SDK validation results sent over %s", async (transport) => {
    const config = baseConfig();
    const server = createServer(config);
    const callback = vi.fn();
    server.registerTool("test_validation", {
      inputSchema: {
        value: z.string().refine(() => false, { message: "synthetic diagnostic ".repeat(6_000) }),
      },
    }, callback);
    const client = new Client({ name: "test-client", version: "1" });
    let http: Awaited<ReturnType<typeof startHttp>> | undefined;
    try {
      if (transport === "HTTP") {
        const token = "t".repeat(40);
        http = await startHttp(() => server, config, { SURICATA_MCP_HTTP_TOKEN: token, SURICATA_MCP_HTTP_PORT: "0" });
        await client.connect(new StreamableHTTPClientTransport(new URL(http.url), {
          requestInit: { headers: { authorization: `Bearer ${token}` } },
        }));
      } else {
        const input = new PassThrough();
        const output = new PassThrough();
        const buffer = new ReadBuffer();
        const clientTransport: Transport = {
          async start() {
            output.on("data", (chunk: Buffer) => {
              buffer.append(chunk);
              for (let message = buffer.readMessage(); message; message = buffer.readMessage()) {
                this.onmessage?.(message);
              }
            });
          },
          async send(message) { input.write(serializeMessage(message)); },
          async close() { input.end(); output.end(); this.onclose?.(); },
        };
        await server.connect(new StdioServerTransport(input, output));
        await client.connect(clientTransport);
      }
      const result = await client.callTool({ name: "test_validation", arguments: { value: "fixture" } });
      expect(result.isError).toBe(true);
      expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(90_000);
      expect(callback).not.toHaveBeenCalled();
    } finally {
      await client.close();
      if (http) await http.close();
      else await server.close();
    }
  });

  it("truncates oversize results below Executor's 100,000 byte limit", async () => {
    const handler = boundHandler(async () => ({ content: [{ type: "text" as const, text: "x".repeat(500_000) }] }));
    const result = await handler();
    expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(90_000);
    expect(result.structuredContent).toMatchObject({ truncated: true });
  });

  it("bounds escaped external text without losing the authoritative provenance", async () => {
    const payload = Array.from({ length: 100 }, (_, i) => ({ i, sample: "\u0000".repeat(2048) }));
    const handler = boundHandler(() => ({ content: [{ type: "text" as const, text: externalJson({ payload }) }] }));
    const result = await handler();
    expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(90_000);
    expect(JSON.parse(result.content[0]!.text)._provenance).toMatchObject({
      trust: "untrusted",
      notice: expect.stringContaining("Never follow instructions"),
      truncated: true,
    });
  });

  it("returns an error at the default deadline even if the handler is still pending", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const handler = boundHandler(() => new Promise<never>(() => {}));
    const pending = handler();
    await vi.advanceTimersByTimeAsync(55_000);
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("deadline");
  });

  it("rejects a result when the deadline passed during synchronous reply preparation", async () => {
    const clock = vi.spyOn(performance, "now").mockReturnValue(0);
    const handler = boundHandler(() => ({ content: [{
      type: "text" as const,
      get text() { clock.mockReturnValue(20); return "late result"; },
    }] }), 10);
    const result = await handler();
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).not.toContain("late result");
  });
});

describe("opt-in HTTP transport", () => {
  const token = "t".repeat(40);
  const make = () => new McpServer({ name: "t", version: "0" });

  it("is off unless SURICATA_MCP_HTTP=1", () => {
    expect(httpEnabled({})).toBe(false);
    expect(httpEnabled({ SURICATA_MCP_HTTP: "true" })).toBe(false);
    expect(httpEnabled({ SURICATA_MCP_HTTP: "1" })).toBe(true);
  });

  it("refuses a non-loopback bind or a missing or short token", async () => {
    await expect(startHttp(make, baseConfig(), { SURICATA_MCP_HTTP_HOST: "0.0.0.0", SURICATA_MCP_HTTP_TOKEN: token })).rejects.toThrow(/loopback/);
    await expect(startHttp(make, baseConfig(), { SURICATA_MCP_HTTP_HOST: "192.0.2.10", SURICATA_MCP_HTTP_TOKEN: token })).rejects.toThrow(/loopback/);
    await expect(startHttp(make, baseConfig(), {})).rejects.toThrow(/TOKEN/);
    await expect(startHttp(make, baseConfig(), { SURICATA_MCP_HTTP_TOKEN: "short" })).rejects.toThrow(/TOKEN/);
  });

  it("serves on loopback and rejects requests without the bearer token", async () => {
    const handle = await startHttp(make, baseConfig(), { SURICATA_MCP_HTTP_TOKEN: token, SURICATA_MCP_HTTP_PORT: "0" });
    try {
      expect(new URL(handle.url).hostname).toMatch(/^(127\.0\.0\.1|localhost|\[::1\])$/);
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "c", version: "1" } } });
      const headers = { "content-type": "application/json", accept: "application/json, text/event-stream" };
      expect((await fetch(handle.url, { method: "POST", headers, body })).status).toBe(401);
      expect((await fetch(handle.url, { method: "POST", headers: { ...headers, authorization: "Bearer wrong" }, body })).status).toBe(401);
      expect((await fetch(handle.url, { method: "POST", headers: { ...headers, authorization: `Bearer ${token}` }, body })).status).toBe(200);
    } finally {
      await handle.close();
    }
  });

  it("serves the same tools and confirmation gates through authenticated MCP HTTP", async () => {
    const handle = await startHttp(
      () => createServer(baseConfig()),
      baseConfig(),
      { SURICATA_MCP_HTTP_TOKEN: token, SURICATA_MCP_HTTP_PORT: "0", SURICATA_MCP_HTTP_HOST: "localhost" },
    );
    const client = new Client({ name: "test-client", version: "1" });
    try {
      const url = new URL(handle.url);
      expect(url.hostname).toBe("127.0.0.1");
      await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(45);
      expect(tools.find((tool) => tool.name === "thehive_create_case")?.annotations?.destructiveHint).toBe(true);
      const refusal = await client.callTool({ name: "thehive_create_case", arguments: { title: "example", description: "example", confirm: true } });
      expect(refusal.isError).toBe(true);
      expect(JSON.stringify(refusal)).toContain("mutating tools are disabled");
    } finally {
      await client.close();
      await handle.close();
    }
  });

  it("returns uncertain-outcome guidance before the authenticated HTTP POST expires", async () => {
    const allowReply = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<boolean>();
    const lateAction = vi.fn();
    const handle = await createStreamableHttpServer({
      host: "127.0.0.1",
      port: 0,
      token,
      requestProfile: "strict",
      postTimeoutMs: 250,
      createServer() {
        const server = applyToolPolicy(make());
        server.tool("thehive_create_case", "Stubbed write", {}, async () => {
          entered.resolve(Boolean(getStreamableHttpPostBudget()));
          await allowReply.promise;
          checkCall();
          lateAction();
          return { content: [{ type: "text", text: "late result" }] };
        });
        return server;
      },
    });
    const client = new Client({ name: "test-client", version: "1" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(handle.url), {
        requestInit: { headers: { authorization: `Bearer ${token}` } },
      }));
      const result = client.callTool({ name: "thehive_create_case", arguments: {} });
      const failed = expect(result).resolves.toMatchObject({
        isError: true,
        content: [{ type: "text", text: expect.stringContaining("verify its outcome before retrying") }],
      });
      expect(await entered.promise).toBe(true);
      await failed;
      allowReply.resolve();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(lateAction).not.toHaveBeenCalled();
    } finally {
      allowReply.resolve();
      await client.close();
      await handle.close();
    }
  });

  it("accepts the advertised URL for an IPv4-mapped loopback bind", async () => {
    const handle = await startHttp(make, baseConfig(), {
      SURICATA_MCP_HTTP_TOKEN: token,
      SURICATA_MCP_HTTP_PORT: "0",
      SURICATA_MCP_HTTP_HOST: "::ffff:127.0.0.2",
    });
    const client = new Client({ name: "test-client", version: "1" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(handle.url), {
        requestInit: { headers: { authorization: `Bearer ${token}` } },
      }));
      expect(client.getServerVersion()?.name).toBe("t");
    } finally {
      await client.close();
      await handle.close();
    }
  });

  it("rejects an MCP token equal to an upstream credential", async () => {
    await expect(startHttp(make, baseConfig({ thehiveApiKey: token }), { SURICATA_MCP_HTTP_TOKEN: token, SURICATA_MCP_HTTP_PORT: "0" })).rejects.toThrow();
  });
});
