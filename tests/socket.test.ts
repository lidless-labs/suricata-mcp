import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createServer, type Server, type Socket } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerSocketTools } from "../src/socket/client.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { SuricataConfig } from "../src/config.js";

const config = (unixSocket: string, allowMutation = true) => ({ unixSocket, allowMutation } as SuricataConfig);
let directory: string;
let socketPath: string;
let server: Server | undefined;

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "suricata-socket-test-"));
  socketPath = join(directory, "suricata.sock");
});

afterEach(async () => {
  if (server?.listening) await new Promise<void>(resolve => server!.close(() => resolve()));
  server = undefined;
  await rm(directory, { recursive: true, force: true });
});

async function listen(handler: (client: Socket) => void) {
  server = createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server!.once("error", reject);
    server!.listen(socketPath, resolve);
  });
}

function readLines(client: Socket, onLine: (line: string) => void) {
  let pending = "";
  client.setEncoding("utf8");
  client.on("data", chunk => {
    pending += chunk;
    let newline: number;
    while ((newline = pending.indexOf("\n")) >= 0) {
      const line = pending.slice(0, newline);
      pending = pending.slice(newline + 1);
      onLine(line);
    }
  });
}

function observeClientClose(client: Socket) {
  let closed = false;
  let resolveClosed!: () => void;
  const wait = new Promise<void>(resolve => { resolveClosed = resolve; });
  client.once("close", () => { closed = true; resolveClosed(); });
  return { wait, closed: () => closed };
}

function tools(path = socketPath, allowMutation = true) {
  const registered = new Map<string, (args: any) => Promise<any>>();
  const fakeServer = { tool: (...args: any[]) => registered.set(args[0], args.at(-1)) } as unknown as McpServer;
  registerSocketTools(fakeServer, config(path, allowMutation));
  return registered;
}

describe("Suricata Unix socket protocol", () => {
  it("negotiates 0.2 and returns parsed JSON from both socket tools", async () => {
    const commands: unknown[] = [];
    await listen(client => {
      let phase: "handshake" | "command" = "handshake";
      readLines(client, line => {
        const message = JSON.parse(line);
        if (phase === "handshake") {
          expect(message).toEqual({ version: "0.2" });
          client.write('{"return":"OK"}\n');
          phase = "command";
          return;
        }
        commands.push(message);
        const reply = message.command === "iface-stat"
          ? '{"return":"OK","message":{"capture":{"packets":12}}}\n'
          : '{"return":"OK","message":"done"}\n';
        client.write(reply);
      });
    });

    const registered = tools();
    const stats = await registered.get("suricata_iface_stat")!({ iface: "eth0" });
    const reload = await registered.get("suricata_reload_rules")!({ confirm: true });
    expect(JSON.parse(stats.content[0].text).response).toEqual({ return: "OK", message: { capture: { packets: 12 } } });
    expect(JSON.parse(reload.content[0].text).response).toEqual({ return: "OK", message: "done" });
    expect(commands).toEqual([
      { command: "iface-stat", arguments: { iface: "eth0" } },
      { command: "reload-rules" },
    ]);
  });

  it("runs all four read-only commands and returns parsed untrusted output", async () => {
    const commands: string[] = [];
    await listen(client => {
      let phase: "handshake" | "command" = "handshake";
      readLines(client, line => {
        const message = JSON.parse(line);
        if (phase === "handshake") {
          client.write('{"return":"OK"}\n');
          phase = "command";
          return;
        }
        commands.push(message.command);
        const payload = message.command === "ruleset-failed-rules"
          ? [{ tenant_id: 0, rule: "alert http any any -> any any", filename: "rules/local.rules", line: 7, error: "invalid rule" }]
          : message.command === "dump-counters" ? { decoder_pkts: 7, detect_alert: 1 }
            : { command: message.command, value: 7 };
        client.write(JSON.stringify({ return: "OK", message: payload }) + "\n");
      });
    });

    const registered = tools(socketPath, false);
    for (const [name, command] of [
      ["suricata_uptime", "uptime"],
      ["suricata_ruleset_stats", "ruleset-stats"],
      ["suricata_ruleset_failed_rules", "ruleset-failed-rules"],
      ["suricata_dump_counters", "dump-counters"],
    ]) {
      const result = await registered.get(name)!({});
      const output = JSON.parse(result.content[0].text);
      expect(result.isError).toBeUndefined();
      if (command === "ruleset-failed-rules") expect(output.failedRules).toHaveLength(1);
      else if (command === "dump-counters") expect(output.counters).toEqual({ decoder_pkts: 7, detect_alert: 1 });
      else expect(output.response).toMatchObject({ return: "OK", message: { command } });
      expect(output._provenance.trust).toBe("untrusted");
      expect(output._provenance.truncated).toBe(false);
    }
    expect(commands).toEqual(["uptime", "ruleset-stats", "ruleset-failed-rules", "dump-counters"]);
  });

  it("preserves failed-rule and counter structures while reporting output truncation", async () => {
    await listen(client => {
      let phase = 0;
      readLines(client, line => {
        const message = JSON.parse(line);
        if (phase++ % 2 === 0) client.write('{"return":"OK"}\n');
        else if (message.command === "ruleset-failed-rules") {
          const failedRules = Array.from({ length: 20 }, (_, index) => ({
            tenant_id: 0,
            rule: `alert http any any -> any any (${"x".repeat(4096)}; sid:${index + 1};)`,
            filename: "rules/local.rules",
            line: index + 1,
            error: "invalid rule",
          }));
          client.write(JSON.stringify({ return: "OK", message: failedRules }) + "\n");
        } else {
          const counters = Object.fromEntries(Array.from({ length: 900 }, (_, index) => [`counter_${index}`, { value: index, enabled: true }]));
          client.write(JSON.stringify({ return: "OK", message: counters }) + "\n");
        }
      });
    });
    const registered = tools();
    const failed = JSON.parse((await registered.get("suricata_ruleset_failed_rules")!({})).content[0].text);
    expect(failed.failedRules).toHaveLength(20);
    expect(failed.failedRules[0]).toMatchObject({ tenant_id: 0, filename: "rules/local.rules", line: 1, error: "invalid rule" });
    expect(failed.failedRules[0].rule).toContain("alert http");
    expect("truncated" in failed).toBe(false);
    expect(failed._provenance.truncated).toBe(true);
    const counters = JSON.parse((await registered.get("suricata_dump_counters")!({})).content[0].text);
    expect(Object.keys(counters.counters)).toHaveLength(100);
    expect(counters.counters.counter_0).toEqual({ value: 0, enabled: true });
    expect("truncated" in counters).toBe(false);
    expect(counters._provenance.truncated).toBe(true);
    expect(counters._provenance.trust).toBe("untrusted");
  });

  it("returns escaped NOK errors for all four read-only commands", async () => {
    await listen(client => {
      let phase: "handshake" | "command" = "handshake";
      readLines(client, () => {
        if (phase === "handshake") {
          phase = "command";
          client.write('{"return":"OK"}\n');
        } else {
          phase = "handshake";
          client.write('{"return":"NOK","message":"<blocked>\\ninvalid"}\n');
        }
      });
    });
    const registered = tools(socketPath, false);
    for (const name of ["suricata_uptime", "suricata_ruleset_stats", "suricata_ruleset_failed_rules", "suricata_dump_counters"]) {
      const result = await registered.get(name)!({});
      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain("\\u003cblocked>\\ninvalid");
    }
  });

  it("reports an unconfigured socket for each read-only command", async () => {
    const unconfigured = tools("");
    for (const name of ["suricata_uptime", "suricata_ruleset_stats", "suricata_ruleset_failed_rules", "suricata_dump_counters"]) {
      const result = await unconfigured.get(name)!({});
      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain("Set SURICATA_UNIX_SOCKET");
    }
  });

  it("waits for a complete reply split across chunks", async () => {
    await listen(client => {
      let phase = 0;
      readLines(client, () => {
        if (phase++ === 0) client.write('{"return":"OK"}\n');
        else {
          client.write('{"return":"OK","message":');
          setTimeout(() => client.write('{"ready":true}}\n'), 5);
        }
      });
    });
    const result = await tools().get("suricata_iface_stat")!({});
    expect(JSON.parse(result.content[0].text).response).toEqual({ return: "OK", message: { ready: true } });
  });

  it("reports a NOK command response", async () => {
    await listen(client => {
      let phase = 0;
      readLines(client, () => client.write(phase++ === 0
        ? '{"return":"OK"}\n'
        : '{"return":"NOK","message":"unknown command"}\n'));
    });
    const result = await tools().get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("NOK");
    expect(result.content[0].text).toContain("unknown command");
  });

  it("rejects malformed JSON and observes the client socket close", async () => {
    let closeObservation!: ReturnType<typeof observeClientClose>;
    await listen(client => {
      closeObservation = observeClientClose(client);
      readLines(client, () => client.write("not json\n"));
    });
    const result = await tools().get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("invalid JSON");
    await closeObservation.wait;
    expect(closeObservation.closed()).toBe(true);
  });

  it("rejects a handshake closed without a reply and observes client close", async () => {
    let closeObservation!: ReturnType<typeof observeClientClose>;
    await listen(client => {
      closeObservation = observeClientClose(client);
      readLines(client, () => client.end());
    });
    const result = await tools().get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("closed before response completed");
    await closeObservation.wait;
    expect(closeObservation.closed()).toBe(true);
  });

  it("reports a rejected handshake", async () => {
    await listen(client => readLines(client, () => client.write('{"return":"NOK"}\n')));
    const result = await tools().get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("handshake rejected");
  });

  it("reports a missing socket path", async () => {
    const result = await tools(join(directory, "missing.sock")).get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("Socket missing");
  });

  it("times out and destroys a socket when the server stays silent", async () => {
    let closeObservation!: ReturnType<typeof observeClientClose>;
    await listen(client => {
      let phase = 0;
      closeObservation = observeClientClose(client);
      readLines(client, () => {
        if (phase++ === 0) client.write('{"return":"OK"}\n');
      });
    });
    const result = await tools().get("suricata_iface_stat")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("timed out");
    await closeObservation.wait;
    expect(closeObservation.closed()).toBe(true);
  }, 15000);
});
