// content-guard: allow infrastructure/private-ipv4 file
import { describe, it, expect, beforeAll } from "vitest";
import { resolve, join } from "node:path";
import { mkdir, mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { SuricataConfig } from "../src/config.js";
import { parseZeekFile, parseZeekHeader, parseZeekLine, parseZeekJsonLine, zeekTsToIso, type ZeekLogMeta } from "../src/parser/zeek.js";
import { registerZeekTools } from "../src/tools/zeek.js";

const TEST_DATA_DIR = resolve(import.meta.dirname, "../test-data");

function createTestConfig(zeekLogsDir = TEST_DATA_DIR): SuricataConfig {
  return {
    evePath: resolve(TEST_DATA_DIR, "eve.json"),
    eveArchiveDir: TEST_DATA_DIR,
    rulesDir: TEST_DATA_DIR,
    maxResults: 1000,
    unixSocket: null,
    zeekLogsDir,
    zeekLogFormat: "auto",
    pcapDir: null,
    mispUrl: null,
    mispApiKey: null,
    thehiveUrl: null,
    thehiveApiKey: null,
    allowMutation: false,
  };
}

type ToolHandler = (args: Record<string, unknown>) => Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }>;

function captureTools(server: McpServer): Map<string, ToolHandler> {
  const tools = new Map<string, ToolHandler>();
  const origTool = server.tool.bind(server);
  server.tool = ((...args: unknown[]) => {
    const name = args[0] as string;
    const handler = args[args.length - 1] as ToolHandler;
    tools.set(name, handler);
    return origTool(...(args as Parameters<typeof origTool>));
  }) as typeof server.tool;
  return tools;
}

function parseResult(result: { content: Array<{ type: string; text: string }> }) {
  return JSON.parse(result.content[0].text);
}

function normalizeUnset(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeUnset);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([, child]) => child !== "")
    .map(([key, child]) => [key, normalizeUnset(normalizeNumbers(child))]));
}

// TSV writes intervals with six decimals and JSON writes plain numbers, so compare numeric values.
function normalizeNumbers(value: unknown): unknown {
  if (typeof value !== "string" || value === "") return value;
  const parts = value.split(",");
  if (!parts.every((part) => part.trim() !== "" && Number.isFinite(Number(part)))) return value;
  return parts.map((part) => String(Number(part))).join(",");
}

describe("Zeek Parser", () => {
  it("should parse Zeek log header", () => {
    const lines = [
      "#separator \\x09",
      "#set_separator\t,",
      "#empty_field\t(empty)",
      "#unset_field\t-",
      "#path\tconn",
      "#fields\tts\tuid\tid.orig_h\tid.orig_p",
      "#types\ttime\tstring\taddr\tport",
    ];
    const meta = parseZeekHeader(lines);
    expect(meta.separator).toBe("\t");
    expect(meta.path).toBe("conn");
    expect(meta.fields).toEqual(["ts", "uid", "id.orig_h", "id.orig_p"]);
    expect(meta.types).toEqual(["time", "string", "addr", "port"]);
  });

  it("should parse a Zeek TSV line", () => {
    const meta: ZeekLogMeta = {
      format: "tsv",
      separator: "\t",
      setSeparator: ",",
      emptyField: "(empty)",
      unsetField: "-",
      path: "conn",
      fields: ["ts", "uid", "id.orig_h", "id.orig_p"],
      types: ["time", "string", "addr", "port"],
    };
    const record = parseZeekLine("1736935200.000000\tCaBC123\t192.168.1.100\t54321", meta);
    expect(record).not.toBeNull();
    expect(record!["ts"]).toBe("1736935200.000000");
    expect(record!["id.orig_h"]).toBe("192.168.1.100");
    expect(record!["id.orig_p"]).toBe("54321");
  });

  it("should handle unset fields as empty string", () => {
    const meta: ZeekLogMeta = {
      format: "tsv",
      separator: "\t",
      setSeparator: ",",
      emptyField: "(empty)",
      unsetField: "-",
      path: "test",
      fields: ["a", "b", "c"],
      types: ["string", "string", "string"],
    };
    const record = parseZeekLine("hello\t-\t(empty)", meta);
    expect(record!["a"]).toBe("hello");
    expect(record!["b"]).toBe("");
    expect(record!["c"]).toBe("");
  });

  it("should skip comment lines", () => {
    const meta: ZeekLogMeta = {
      format: "tsv",
      separator: "\t",
      setSeparator: ",",
      emptyField: "(empty)",
      unsetField: "-",
      path: "test",
      fields: ["a"],
      types: ["string"],
    };
    const record = parseZeekLine("#close\t2025-01-15", meta);
    expect(record).toBeNull();
  });

  it("should parse conn.log file", async () => {
    const { meta, records } = await parseZeekFile(resolve(TEST_DATA_DIR, "conn.log"));
    expect(meta.path).toBe("conn");
    expect(meta.fields).toContain("id.orig_h");
    expect(records.length).toBe(12);
  });

  it("should parse dns.log file", async () => {
    const { meta, records } = await parseZeekFile(resolve(TEST_DATA_DIR, "dns.log"));
    expect(meta.path).toBe("dns");
    expect(records.length).toBe(8);
  });

  it("should filter records during parse", async () => {
    const { records } = await parseZeekFile(resolve(TEST_DATA_DIR, "conn.log"), {
      filter: (r) => r["proto"] === "udp",
    });
    expect(records.length).toBe(1);
    expect(records[0]["id.orig_h"]).toBe("192.168.1.50");
  });

  it("should respect maxRecords limit", async () => {
    const { records } = await parseZeekFile(resolve(TEST_DATA_DIR, "conn.log"), {
      maxRecords: 3,
    });
    expect(records.length).toBe(3);
  });

  it("should return empty for non-existent file", async () => {
    const { records } = await parseZeekFile("/nonexistent/path/conn.log");
    expect(records).toEqual([]);
  });

  it("should parse flat and nested Zeek JSON fields as strings", () => {
    expect(parseZeekJsonLine('{"ts":1736935200,"id.orig_h":"192.0.2.10","id":{"resp_h":"198.51.100.10"},"missed":null,"local_orig":true,"established":false,"tunnel_parents":["parent-a","parent-b"]}')).toEqual({
      ts: "1736935200", "id.orig_h": "192.0.2.10", "id.resp_h": "198.51.100.10", missed: "", local_orig: "T", established: "F", tunnel_parents: "parent-a,parent-b",
    });
  });

  it("should detect JSON per file and warn when forced to TSV", async () => {
    const file = resolve(TEST_DATA_DIR, "json-parity/conn.log");
    const { records, meta } = await parseZeekFile(file);
    expect(meta.format).toBe("json");
    expect(records).toHaveLength(12);
    await expect(parseZeekFile(file, { format: "tsv" })).rejects.toThrow(/format mismatch.*JSON.*TSV/i);
  });

  it("should convert numeric and ISO Zeek timestamps", () => {
    expect(zeekTsToIso("1736935200")).toBe("2025-01-15T10:00:00.000Z");
    expect(zeekTsToIso("2025-01-15T10:00:00Z")).toBe("2025-01-15T10:00:00.000Z");
  });

  it("should detect JSON after comment headers, skip malformed lines, and honor empty-file format overrides", async () => {
    const dir = await mkdtemp(join(tmpdir(), "zeek-parser-"));
    try {
      const file = join(dir, "conn.log");
      await writeFile(file, '#path\tconn\n\n{"ts":1736935200,"id.orig_p":443}\n{malformed\n');
      const parsed = await parseZeekFile(file);
      expect(parsed.meta.format).toBe("json");
      expect(parsed.records).toEqual([{ ts: "1736935200", "id.orig_p": "443" }]);
      await writeFile(file, "");
      expect((await parseZeekFile(file, { format: "json" })).meta.format).toBe("json");
      expect((await parseZeekFile(file, { format: "json" })).records).toEqual([]);
      await writeFile(file, '#path\tconn\n#fields\tts\tid.orig_p\n1736935200.000000\t443\n');
      await expect(parseZeekFile(file, { format: "json" })).rejects.toThrow(/format mismatch.*TSV.*JSON/i);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("should preserve records across Zeek-shaped JSON and TSV logs", async () => {
    for (const name of ["conn", "dns", "http", "ssl", "files", "ssh", "weird"]) {
      const tsv = await parseZeekFile(resolve(TEST_DATA_DIR, `json-parity-tsv/${name}.log`));
      const json = await parseZeekFile(resolve(TEST_DATA_DIR, `json-parity/${name}.log`));
      expect(normalizeUnset(json.records)).toEqual(normalizeUnset(tsv.records));
    }
  });
});

describe("Zeek Tools", () => {
  let tools: Map<string, ToolHandler>;

  beforeAll(() => {
    const config = createTestConfig();
    const server = new McpServer({ name: "test", version: "1.0.0" });
    tools = captureTools(server);
    registerZeekTools(server, config);
  });

  it("should register all Zeek tools", () => {
    expect(tools.has("zeek_query_connections")).toBe(true);
    expect(tools.has("zeek_query_dns")).toBe(true);
    expect(tools.has("zeek_query_http")).toBe(true);
    expect(tools.has("zeek_query_ssl")).toBe(true);
    expect(tools.has("zeek_query_files")).toBe(true);
    expect(tools.has("zeek_query_ssh")).toBe(true);
    expect(tools.has("zeek_query_weird")).toBe(true);
    expect(tools.has("zeek_connection_summary")).toBe(true);
  });

  it("should return matching results from paired TSV and JSON fixtures for every Zeek query tool", async () => {
    const jsonServer = new McpServer({ name: "json-test", version: "1.0.0" });
    const jsonTools = captureTools(jsonServer);
    registerZeekTools(jsonServer, createTestConfig(resolve(TEST_DATA_DIR, "json-parity")));
    const tsvServer = new McpServer({ name: "tsv-test", version: "1.0.0" });
    const tsvTools = captureTools(tsvServer);
    registerZeekTools(tsvServer, createTestConfig(resolve(TEST_DATA_DIR, "json-parity-tsv")));
    for (const name of ["zeek_query_connections", "zeek_query_dns", "zeek_query_http", "zeek_query_ssl", "zeek_query_files", "zeek_query_ssh", "zeek_query_weird", "zeek_connection_summary"]) {
      expect(normalizeUnset(parseResult(await jsonTools.get(name)!({}))))
        .toEqual(normalizeUnset(parseResult(await tsvTools.get(name)!({}))));
    }
    for (const authSuccess of [true, false]) {
      const jsonResult = parseResult(await jsonTools.get("zeek_query_ssh")!({ authSuccess }));
      const tsvResult = parseResult(await tsvTools.get("zeek_query_ssh")!({ authSuccess }));
      expect(normalizeUnset(jsonResult)).toEqual(normalizeUnset(tsvResult));
      expect(jsonResult.count).toBe(1);
    }
  });

  it("should keep vector fields and numeric fields equal across paired fixtures", async () => {
    const json = await parseZeekFile(resolve(TEST_DATA_DIR, "json-parity", "dns.log"), { format: "json" });
    const tsv = await parseZeekFile(resolve(TEST_DATA_DIR, "json-parity-tsv", "dns.log"), { format: "tsv" });
    expect(json.records[0].answers).toBe(tsv.records[0].answers);
    expect(Number(json.records[0].rtt)).toBe(Number(tsv.records[0].rtt));
    expect(json.records[0].TTLs.split(",").map(Number)).toEqual(tsv.records[0].TTLs.split(",").map(Number));
  });

  it("should treat an unset duration the same way in JSON and TSV", async () => {
    const dir = await mkdtemp(join(tmpdir(), "zeek-duration-"));
    try {
      const jsonDir = join(dir, "json");
      const tsvDir = join(dir, "tsv");
      await mkdir(jsonDir);
      await mkdir(tsvDir);
      await writeFile(join(jsonDir, "conn.log"), JSON.stringify({
        ts: 1736935200, uid: "Cunset1", "id.orig_h": "192.0.2.10", "id.orig_p": 443,
        "id.resp_h": "198.51.100.10", "id.resp_p": 443, proto: "tcp", conn_state: "S0",
      }) + "\n");
      await writeFile(join(tsvDir, "conn.log"), [
        "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tconn_state",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tinterval\tstring",
        "1736935200.000000\tCunset1\t192.0.2.10\t443\t198.51.100.10\t443\ttcp\t-\tS0",
      ].join("\n") + "\n");
      for (const logDir of [jsonDir, tsvDir]) {
        const server = new McpServer({ name: "duration-test", version: "1.0.0" });
        const durationTools = captureTools(server);
        registerZeekTools(server, createTestConfig(logDir));
        const result = parseResult(await durationTools.get("zeek_query_connections")!({ minDuration: 0 }));
        expect(result.count).toBe(0);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("should detect JSON after an indented comment and reject a header-only TSV file forced to JSON", async () => {
    const dir = await mkdtemp(join(tmpdir(), "zeek-detect-"));
    try {
      const jsonFile = join(dir, "indented.log");
      await writeFile(jsonFile, '  #comment\n{"ts":1736935200,"uid":"Cjson1"}\n');
      const parsed = await parseZeekFile(jsonFile);
      expect(parsed.meta.format).toBe("json");
      expect(parsed.records).toEqual([{ ts: "1736935200", uid: "Cjson1" }]);

      const headerOnly = join(dir, "header-only.log");
      await writeFile(headerOnly, "#separator \\x09\n#path\tconn\n#fields\tts\tuid\n#close\t2025-01-15-10-00-00\n");
      await expect(parseZeekFile(headerOnly, { format: "json" })).rejects.toThrow(/detected TSV/);
      expect((await parseZeekFile(headerOnly)).meta.format).toBe("tsv");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("should filter an ISO timestamp JSON record through time bounds", async () => {
    const dir = await mkdtemp(join(tmpdir(), "zeek-time-"));
    try {
      await writeFile(join(dir, "conn.log"), JSON.stringify({
        ts: "2025-01-15T10:00:00Z", "id.orig_h": "192.0.2.10", "id.orig_p": 443,
        "id.resp_h": "198.51.100.10", "id.resp_p": 8443, proto: "tcp", service: "ssl",
        duration: "1", orig_bytes: "10", resp_bytes: "20", conn_state: "SF",
      }) + "\n");
      const server = new McpServer({ name: "iso-test", version: "1.0.0" });
      const isoTools = captureTools(server);
      registerZeekTools(server, createTestConfig(dir));
      const included = parseResult(await isoTools.get("zeek_query_connections")!({
        timeFrom: "2025-01-15T10:00:00Z", timeTo: "2025-01-15T10:00:01Z",
      }));
      const excluded = parseResult(await isoTools.get("zeek_query_connections")!({
        timeFrom: "2025-01-15T10:00:01Z", timeTo: "2025-01-15T10:00:02Z",
      }));
      expect(included.count).toBe(1);
      expect(excluded.count).toBe(0);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("should query all connections", async () => {
    const result = await tools.get("zeek_query_connections")!({});
    const data = parseResult(result);
    expect(data.count).toBe(12);
  });

  it("should filter connections by source IP", async () => {
    const result = await tools.get("zeek_query_connections")!({ srcIp: "192.168.1.100" });
    const data = parseResult(result);
    expect(data.count).toBeGreaterThan(0);
    for (const conn of data.connections) {
      expect(conn["id.orig_h"]).toBe("192.168.1.100");
    }
  });

  it("should filter connections by protocol", async () => {
    const result = await tools.get("zeek_query_connections")!({ proto: "udp" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should filter connections by service", async () => {
    const result = await tools.get("zeek_query_connections")!({ service: "ssh" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should filter connections by minimum bytes", async () => {
    const result = await tools.get("zeek_query_connections")!({ minBytes: 100000 });
    const data = parseResult(result);
    expect(data.count).toBeGreaterThan(0);
  });

  it("should generate connection summary", async () => {
    const result = await tools.get("zeek_connection_summary")!({});
    const data = parseResult(result);
    expect(data.totalConnections).toBe(12);
    expect(data.topSources.length).toBeGreaterThan(0);
    expect(data.protocolDistribution.length).toBeGreaterThan(0);
  });

  it("should query DNS logs", async () => {
    const result = await tools.get("zeek_query_dns")!({});
    const data = parseResult(result);
    expect(data.count).toBe(8);
  });

  it("should filter DNS by query name", async () => {
    const result = await tools.get("zeek_query_dns")!({ query: "evil" });
    const data = parseResult(result);
    expect(data.count).toBeGreaterThan(0);
  });

  it("should filter DNS by rcode", async () => {
    const result = await tools.get("zeek_query_dns")!({ rcode: "NXDOMAIN" });
    const data = parseResult(result);
    expect(data.count).toBe(3);
  });

  it("should query HTTP logs", async () => {
    const result = await tools.get("zeek_query_http")!({});
    const data = parseResult(result);
    expect(data.count).toBe(4);
  });

  it("should filter HTTP by host", async () => {
    const result = await tools.get("zeek_query_http")!({ host: "malware" });
    const data = parseResult(result);
    expect(data.count).toBe(2);
  });

  it("should filter HTTP by method", async () => {
    const result = await tools.get("zeek_query_http")!({ method: "POST" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should query SSL logs", async () => {
    const result = await tools.get("zeek_query_ssl")!({});
    const data = parseResult(result);
    expect(data.count).toBe(3);
  });

  it("should filter SSL by server name", async () => {
    const result = await tools.get("zeek_query_ssl")!({ serverName: "suspicious" });
    const data = parseResult(result);
    expect(data.count).toBe(2);
  });

  it("should query files logs", async () => {
    const result = await tools.get("zeek_query_files")!({});
    const data = parseResult(result);
    expect(data.count).toBe(3);
  });

  it("should filter files by mime type", async () => {
    const result = await tools.get("zeek_query_files")!({ mimeType: "octet-stream" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should query SSH logs", async () => {
    const result = await tools.get("zeek_query_ssh")!({});
    const data = parseResult(result);
    expect(data.count).toBe(2);
  });

  it("should filter SSH by auth success", async () => {
    const result = await tools.get("zeek_query_ssh")!({ authSuccess: true });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should filter SSH by client software", async () => {
    const result = await tools.get("zeek_query_ssh")!({ client: "PuTTY" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should query weird logs", async () => {
    const result = await tools.get("zeek_query_weird")!({});
    const data = parseResult(result);
    expect(data.count).toBe(4);
  });

  it("should filter weird by name", async () => {
    const result = await tools.get("zeek_query_weird")!({ name: "checksum" });
    const data = parseResult(result);
    expect(data.count).toBe(1);
  });

  it("should handle missing Zeek config gracefully", async () => {
    const noZeekConfig: SuricataConfig = { ...createTestConfig(), zeekLogsDir: null };
    const server2 = new McpServer({ name: "test", version: "1.0.0" });
    const tools2 = captureTools(server2);
    registerZeekTools(server2, noZeekConfig);
    const result = await tools2.get("zeek_query_connections")!({});
    expect(result.isError).toBe(true);
  });
});
