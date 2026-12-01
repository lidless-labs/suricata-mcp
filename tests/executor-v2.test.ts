import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  assertNoDrift,
  assertToolAnnotations,
  recordToolAnnotations,
} from "@lidless-labs/effect-operator-kit";
import type { SuricataConfig } from "../src/config.js";
import { QueryEngine } from "../src/query/engine.js";
import { registerAllTools } from "../src/server.js";
import { TOOL_TIERS, annotationsFor, applyToolPolicy, boundHandler } from "../src/tool-policy.js";
import { execFileAsync } from "../src/tools/exec.js";
import { REPLAY_TIMEOUT_MS, registerPcapTools } from "../src/tools/pcap.js";
import { httpEnabled, startHttp } from "../src/http-transport.js";

vi.mock("../src/tools/exec.js", () => ({ execFileAsync: vi.fn() }));
const execMock = vi.mocked(execFileAsync) as unknown as ReturnType<typeof vi.fn>;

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

afterEach(() => { vi.useRealTimers(); execMock.mockReset(); });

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
    expect(tools.size).toBeGreaterThan(40);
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
  it("truncates oversize results below Executor's 100,000 byte limit", async () => {
    const handler = boundHandler(async () => ({ content: [{ type: "text" as const, text: "x".repeat(500_000) }] }));
    const result = await handler();
    expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThan(100_000);
    expect(result.structuredContent).toMatchObject({ truncated: true });
  });

  it("returns an error result instead of waiting past the deadline", async () => {
    vi.useFakeTimers();
    const handler = boundHandler(() => new Promise<never>(() => {}), 55_000);
    const pending = handler();
    await vi.advanceTimersByTimeAsync(55_000);
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("55 second");
  });
});

describe("offline PCAP replay time bound", () => {
  it("passes a timeout under 55 seconds to the stubbed subprocess and keeps the gates", async () => {
    expect(REPLAY_TIMEOUT_MS).toBeLessThan(55_000);
    const dir = await mkdtemp(join(tmpdir(), "pcap-"));
    await writeFile(join(dir, "sample.pcap"), "synthetic");
    execMock.mockResolvedValue({ stdout: "ok\n", stderr: "" });
    const config = baseConfig({ pcapDir: dir, allowMutation: true });
    const { server } = (() => {
      const handlers = new Map<string, (a: unknown) => Promise<any>>();
      return { server: { tool: (n: string, _d: string, _s: unknown, h: any) => handlers.set(n, h), handlers } };
    })();
    registerPcapTools(server as unknown as McpServer, config);
    const run = (server as any).handlers.get("pcap_replay_zeek");

    // Gates still apply: no confirm means no subprocess.
    expect((await run({ filename: "sample.pcap" })).isError).toBe(true);
    expect(execMock).not.toHaveBeenCalled();

    await run({ filename: "sample.pcap", confirm: true });
    expect(execMock).toHaveBeenCalledTimes(1);
    expect(execMock.mock.calls[0]![2]).toEqual({ timeout: REPLAY_TIMEOUT_MS });

    // A killed subprocess reports the timeout and does not start a job.
    execMock.mockRejectedValue(Object.assign(new Error("Command failed"), { killed: true, signal: "SIGTERM" }));
    const timedOut = await run({ filename: "sample.pcap", confirm: true });
    expect(timedOut.isError).toBe(true);
    expect(timedOut.content[0].text).toContain("timed out after 50 seconds");
  });

  it("keeps the replay gate off when mutation is disabled", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pcap-"));
    await writeFile(join(dir, "sample.pcap"), "synthetic");
    const handlers = new Map<string, (a: unknown) => Promise<any>>();
    registerPcapTools({ tool: (n: string, _d: string, _s: unknown, h: any) => handlers.set(n, h) } as unknown as McpServer, baseConfig({ pcapDir: dir }));
    const result = await handlers.get("pcap_replay_suricata")!({ filename: "sample.pcap", confirm: true });
    expect(result.isError).toBe(true);
    expect(execMock).not.toHaveBeenCalled();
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

  it("rejects an MCP token equal to an upstream credential", async () => {
    await expect(startHttp(make, baseConfig({ thehiveApiKey: token }), { SURICATA_MCP_HTTP_TOKEN: token, SURICATA_MCP_HTTP_PORT: "0" })).rejects.toThrow();
  });
});
