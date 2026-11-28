import { describe, it, expect } from "vitest";
import { resolve, join } from "node:path";
import { mkdtemp, writeFile, utimes, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { gzipSync } from "node:zlib";
import { findEveFiles, parseEveFile, parseEveFiles } from "../src/parser/eve.js";
import { parseRule, parseRuleFile, loadAllRules } from "../src/parser/rules.js";

const TEST_EVE = resolve(import.meta.dirname, "../test-data/eve.json");
const TEST_RULES = resolve(import.meta.dirname, "../test-data/sample.rules");
const TEST_RULES_DIR = resolve(import.meta.dirname, "../test-data");

describe("EVE JSON Parser", () => {
  it("should parse all events from test EVE file", async () => {
    const events = await parseEveFile(TEST_EVE);
    expect(events.length).toBeGreaterThan(0);
  });

  it("should filter by event type", async () => {
    const alerts = await parseEveFile(TEST_EVE, { eventTypes: ["alert"] });
    expect(alerts.length).toBe(5);
    for (const event of alerts) {
      expect(event.event_type).toBe("alert");
    }
  });

  it("should filter flows", async () => {
    const flows = await parseEveFile(TEST_EVE, { eventTypes: ["flow"] });
    expect(flows.length).toBe(4);
    for (const event of flows) {
      expect(event.event_type).toBe("flow");
    }
  });

  it("should filter DNS events", async () => {
    const dns = await parseEveFile(TEST_EVE, { eventTypes: ["dns"] });
    expect(dns.length).toBe(4);
  });

  it("should filter HTTP events", async () => {
    const http = await parseEveFile(TEST_EVE, { eventTypes: ["http"] });
    expect(http.length).toBe(3);
  });

  it("should filter TLS events", async () => {
    const tls = await parseEveFile(TEST_EVE, { eventTypes: ["tls"] });
    expect(tls.length).toBe(3);
  });

  it("should filter fileinfo events", async () => {
    const files = await parseEveFile(TEST_EVE, { eventTypes: ["fileinfo"] });
    expect(files.length).toBe(2);
  });

  it("should filter SSH events", async () => {
    const ssh = await parseEveFile(TEST_EVE, { eventTypes: ["ssh"] });
    expect(ssh.length).toBe(2);
  });

  it("should filter anomaly events", async () => {
    const anomalies = await parseEveFile(TEST_EVE, { eventTypes: ["anomaly"] });
    expect(anomalies.length).toBe(2);
  });

  it("should filter stats events", async () => {
    const stats = await parseEveFile(TEST_EVE, { eventTypes: ["stats"] });
    expect(stats.length).toBe(1);
  });

  it("should respect maxEvents limit", async () => {
    const events = await parseEveFile(TEST_EVE, { maxEvents: 3 });
    expect(events.length).toBe(3);
  });

  it("should filter by time range", async () => {
    const events = await parseEveFile(TEST_EVE, {
      eventTypes: ["alert"],
      timeRange: {
        timeFrom: "2025-01-15T10:00:00Z",
        timeTo: "2025-01-15T10:02:00Z",
      },
    });
    // The time range includes events at both bounds.
    expect(events.length).toBeGreaterThanOrEqual(2);
    expect(events.length).toBeLessThanOrEqual(3);
  });

  it("orders rotated files by numeric index despite delaycompress mtimes", async () => {
    const dir = await mkdtemp(join(tmpdir(), "eve-rotated-"));
    try {
      const newer = join(dir, "eve.json.2");
      const older = join(dir, "eve.json.10.gz");
      const newestEvents = Array.from({ length: 3 }, (_, index) => ({
        event_type: "alert",
        timestamp: `2026-01-02T00:00:${String(index).padStart(2, "0")}Z`,
        marker: `newer-${index}`,
      }));
      await writeFile(newer, newestEvents.map((event) => JSON.stringify(event)).join("\n") + "\n");
      await writeFile(older, gzipSync(JSON.stringify({ event_type: "alert", timestamp: "2026-01-01T00:00:00Z", marker: "older" }) + "\n"));
      // delaycompress can give an older .10.gz file a newer mtime than .2.
      await utimes(newer, new Date("2026-01-03T00:00:00Z"), new Date("2026-01-03T00:00:00Z"));
      await utimes(older, new Date("2026-01-04T00:00:00Z"), new Date("2026-01-04T00:00:00Z"));

      const files = await findEveFiles(dir, join(dir, "eve.json"));
      expect(files).toEqual([newer, older]);
      const events = await parseEveFiles(files, { maxEvents: 2 });
      expect(events.map((event) => (event as any).marker)).toEqual(["newer-2", "newer-1"]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("orders dated rotations newest first after the live file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "eve-dated-"));
    const live = join(dir, "eve.json");
    const older = join(dir, "eve.json-20260101");
    const newer = join(dir, "eve.json-20260102");
    try {
      await Promise.all([live, older, newer].map((file) => writeFile(file, "")));
      await utimes(live, new Date("2026-01-01T00:00:00Z"), new Date("2026-01-01T00:00:00Z"));
      await utimes(newer, new Date("2026-01-02T00:00:00Z"), new Date("2026-01-02T00:00:00Z"));
      await utimes(older, new Date("2026-01-03T00:00:00Z"), new Date("2026-01-03T00:00:00Z"));

      expect(await findEveFiles(dir, live)).toEqual([live, newer, older]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("parses both dated EVE filename formats before rotation indices", async () => {
    const dir = await mkdtemp(join(tmpdir(), "eve-date-formats-"));
    const datedFiles = [
      join(dir, "eve-2026-01-01.json"),
      join(dir, "eve-2026-01-02.json"),
      join(dir, "eve.json.20260101"),
      join(dir, "eve.json.20260102"),
    ];
    try {
      await Promise.all(datedFiles.map((file) => writeFile(file, "")));
      await utimes(datedFiles[0], new Date("2026-01-04T00:00:00Z"), new Date("2026-01-04T00:00:00Z"));
      await utimes(datedFiles[1], new Date("2026-01-01T00:00:00Z"), new Date("2026-01-01T00:00:00Z"));
      await utimes(datedFiles[2], new Date("2026-01-04T00:00:00Z"), new Date("2026-01-04T00:00:00Z"));
      await utimes(datedFiles[3], new Date("2026-01-01T00:00:00Z"), new Date("2026-01-01T00:00:00Z"));

      const files = await findEveFiles(dir, join(dir, "eve.json"));
      expect(files.indexOf(datedFiles[1])).toBeLessThan(files.indexOf(datedFiles[0]));
      expect(files.indexOf(datedFiles[3])).toBeLessThan(files.indexOf(datedFiles[2]));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("compares mixed timestamp offsets as instants", async () => {
    const dir = await mkdtemp(join(tmpdir(), "eve-offsets-"));
    const file = join(dir, "eve.json");
    try {
      const timestamps = [
        "2026-10-22T05:00:00.123456+0000",
        "2026-10-22T05:00:00.123Z",
        "2026-10-22T00:00:00.123-05:00",
        "2026-10-22T05:00:00.124+00:00",
      ];
      await writeFile(file, timestamps.map((timestamp, index) => JSON.stringify({ event_type: "alert", timestamp, marker: index })).join("\n") + "\n");
      const events = await parseEveFile(file, {
        timeRange: { timeFrom: "2026-10-22T05:00:00.123+00:00", timeTo: "2026-10-22T00:00:00.123-05:00" },
      });
      expect(events.map((event) => (event as any).marker).sort()).toEqual([0, 1, 2]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("should return empty array for non-existent file", async () => {
    const events = await parseEveFile("/nonexistent/path/eve.json");
    expect(events).toEqual([]);
  });

  it("should parse alert event fields correctly", async () => {
    const alerts = await parseEveFile(TEST_EVE, { eventTypes: ["alert"], maxEvents: 1 });
    const alert = alerts[0] as any;
    expect(alert.event_type).toBe("alert");
    expect(alert.src_ip).toBeDefined();
    expect(alert.dest_ip).toBeDefined();
    expect(alert.alert).toBeDefined();
    expect(alert.alert.signature_id).toBeDefined();
    expect(alert.alert.signature).toBeDefined();
    expect(alert.alert.severity).toBeDefined();
    expect(alert.alert.action).toBeDefined();
  });

  it("should parse flow event fields correctly", async () => {
    const flows = await parseEveFile(TEST_EVE, { eventTypes: ["flow"], maxEvents: 1 });
    const flow = flows[0] as any;
    expect(flow.event_type).toBe("flow");
    expect(flow.flow).toBeDefined();
    expect(flow.flow.bytes_toserver).toBeDefined();
    expect(flow.flow.bytes_toclient).toBeDefined();
    expect(flow.flow.state).toBeDefined();
  });
});

describe("Suricata Rule Parser", () => {
  it("should parse a simple alert rule", () => {
    const rule = parseRule('alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Test Rule"; sid:1000001; rev:1; classtype:trojan-activity;)');
    expect(rule).not.toBeNull();
    expect(rule!.action).toBe("alert");
    expect(rule!.proto).toBe("tcp");
    expect(rule!.sid).toBe(1000001);
    expect(rule!.rev).toBe(1);
    expect(rule!.msg).toBe("Test Rule");
    expect(rule!.classtype).toBe("trojan-activity");
    expect(rule!.enabled).toBe(true);
  });

  it("should parse a disabled rule", () => {
    const rule = parseRule('# alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Disabled Rule"; sid:1000002; rev:1; classtype:misc-activity;)');
    expect(rule).not.toBeNull();
    expect(rule!.enabled).toBe(false);
    expect(rule!.sid).toBe(1000002);
  });

  it("should parse a drop rule", () => {
    const rule = parseRule('drop tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"Drop SSH"; sid:1000003; rev:1; classtype:attempted-admin;)');
    expect(rule).not.toBeNull();
    expect(rule!.action).toBe("drop");
  });

  it("should parse a pass rule", () => {
    const rule = parseRule('pass tcp $HOME_NET any -> $EXTERNAL_NET 443 (msg:"Pass HTTPS"; sid:1000004; rev:1; classtype:not-suspicious;)');
    expect(rule).not.toBeNull();
    expect(rule!.action).toBe("pass");
  });

  it("should return null for comments", () => {
    const rule = parseRule("# This is just a comment");
    expect(rule).toBeNull();
  });

  it("should return null for empty lines", () => {
    const rule = parseRule("");
    expect(rule).toBeNull();
  });

  it("should parse rule file", async () => {
    const rules = await parseRuleFile(TEST_RULES);
    expect(rules.length).toBeGreaterThan(0);
    const enabledRules = rules.filter((r) => r.enabled);
    const disabledRules = rules.filter((r) => !r.enabled);
    expect(enabledRules.length).toBeGreaterThan(0);
    expect(disabledRules.length).toBeGreaterThan(0);
  });

  it("should extract references", () => {
    const rule = parseRule('alert tcp any any -> any any (msg:"Test"; reference:url,abuse.ch/emotet; sid:999; rev:1;)');
    expect(rule).not.toBeNull();
    expect(rule!.reference).toContain("url,abuse.ch/emotet");
  });

  it("should extract content matches", () => {
    const rule = parseRule('alert tcp any any -> any any (msg:"Test"; content:"|16 03|"; content:"test"; sid:999; rev:1;)');
    expect(rule).not.toBeNull();
    expect(rule!.content).toContain("|16 03|");
    expect(rule!.content).toContain("test");
  });

  it("should load all rules from directory", async () => {
    const rules = await loadAllRules(TEST_RULES_DIR);
    expect(rules.length).toBeGreaterThan(0);
  });

  it("should return empty for non-existent rules directory", async () => {
    const rules = await loadAllRules("/nonexistent/dir");
    expect(rules).toEqual([]);
  });

  it("should parse bidirectional rules", () => {
    const rule = parseRule('alert tcp any any <> any any (msg:"Bidirectional"; sid:999; rev:1;)');
    expect(rule).not.toBeNull();
    expect(rule!.direction).toBe("<>");
  });
});
