import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const source = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const expectedBins = {
  suricatactrl: "dist/cli.js",
  suricatactl: "dist/cli.js",
  "suricata-mcp": "dist/mcp-bin.js",
};
const temporaryDir = mkdtempSync(join(tmpdir(), "suricata-mcp-pack-"));
const installDir = join(temporaryDir, "install");
const fixtures = join(root, "test-data");
const fixtureEnv = {
  SURICATA_EVE_LOG: join(fixtures, "eve.json"),
  SURICATA_EVE_ARCHIVE: fixtures,
};
const timeout = 10_000;

async function inspectServer(command, args) {
  const client = new Client({ name: "installed-package-check", version: "1" });
  const transport = new StdioClientTransport({
    command,
    args,
    cwd: installDir,
    env: fixtureEnv,
  });

  try {
    await client.connect(transport, { timeout });
    const tools = [];
    let cursor;
    do {
      const page = await client.listTools({ cursor }, { timeout });
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor !== undefined);
    return {
      serverInfo: client.getServerVersion(),
      tools: tools.sort((a, b) => a.name.localeCompare(b.name)),
    };
  } finally {
    await client.close();
  }
}

function runCli(command, args, env = {}) {
  return execFileSync(command, args, {
    cwd: installDir,
    env: { PATH: process.env.PATH, ...fixtureEnv, ...env },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout,
  }).trim();
}

try {
  mkdirSync(installDir);
  const [packed] = JSON.parse(execFileSync("npm", [
    "pack", "--json", "--pack-destination", temporaryDir,
  ], { cwd: root, encoding: "utf8" }));
  console.log("npm pack inventory:\n" + packed.files.map(({ path }) => path).join("\n"));
  execFileSync("npm", [
    "install", "--no-audit", "--no-fund", "--ignore-scripts", "--omit=dev",
    join(temporaryDir, packed.filename),
  ], { cwd: installDir, stdio: "inherit" });

  const modules = join(installDir, "node_modules");
  const installed = join(modules, source.name);
  const manifest = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
  assert.equal(packed.version, source.version);
  assert.equal(manifest.version, source.version);
  assert.equal(manifest.main, source.main);
  assert.deepEqual(manifest.bin, expectedBins);

  for (const [name, target] of Object.entries(expectedBins)) {
    assert.equal(realpathSync(join(modules, ".bin", name)), join(installed, target));
  }

  const reference = await inspectServer(process.execPath, [join(root, source.main)]);
  assert.equal(reference.serverInfo?.name, source.name);
  assert.equal(reference.serverInfo?.version, manifest.version);
  assert.ok(reference.tools.length > 0);
  assert.equal(new Set(reference.tools.map(({ name }) => name)).size, reference.tools.length);
  assert.ok(reference.tools.every(({ annotations }) => typeof annotations?.destructiveHint === "boolean"));
  assert.equal(reference.tools.find(({ name }) => name === "pcap_replay_zeek")?.annotations.destructiveHint, true);
  assert.equal(reference.tools.find(({ name }) => name === "thehive_create_alert")?.annotations.openWorldHint, true);

  assert.deepEqual(await inspectServer(process.execPath, [join(installed, manifest.main)]), reference);
  const dedicated = join(modules, ".bin", "suricata-mcp");
  assert.deepEqual(await inspectServer(dedicated, []), reference);

  for (const name of ["suricatactrl", "suricatactl"]) {
    const command = join(modules, ".bin", name);
    assert.equal(runCli(command, ["--version"]), manifest.version);
    assert.match(runCli(command, ["--help"]), /suricatactrl status/);
    assert.deepEqual(await inspectServer(command, ["mcp"]), reference);
    const status = JSON.parse(runCli(command, ["status", "--json"]));
    assert.equal(status.ok, true);
    assert.equal(status.config.allowMutation, false);
    for (const group of ["alerts", "flows", "dns"]) {
      const events = JSON.parse(runCli(command, [group, "query", "--limit", "1", "--json"]));
      assert.equal(events.length, 1, group);
    }
    assert.throws(() => runCli(command, ["alerts", "query", "--time-from", "invalid"]), {
      status: 1,
      stderr: /must be an ISO 8601 date-time/,
    });
    const beaconing = JSON.parse(runCli(command, ["beaconing", "detect", "--json"]));
    assert.ok(beaconing.totalFlowsAnalyzed > 0);
    assert.ok(Array.isArray(beaconing.candidates));
  }

  for (const [command, args] of [
    [process.execPath, [join(installed, manifest.main)]],
    [dedicated, []],
    ...["suricatactrl", "suricatactl"].map((name) => [join(modules, ".bin", name), ["mcp"]]),
  ]) {
    assert.throws(() => runCli(command, args, { SURICATA_MCP_HTTP: "1" }), {
      status: 1,
      stderr: /SURICATA_MCP_HTTP_TOKEN/,
    });
  }

  console.log(`Installed ${manifest.name} ${reference.serverInfo.version}: ${reference.tools.length} tools across all four MCP command paths.`);
} finally {
  rmSync(temporaryDir, { recursive: true, force: true });
}
