import { EventEmitter } from "node:events";
import { execFile } from "node:child_process";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, expect, it, vi } from "vitest";
import type { SuricataConfig } from "../src/config.js";
import { applyToolPolicy } from "../src/tool-policy.js";
import { registerPcapTools } from "../src/tools/pcap.js";

vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  execFile: vi.fn(),
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, stat: vi.fn(actual.stat) };
});

type ReplayArgs = { filename: string; confirm: true };
type ReplayResult = { isError?: boolean; content: Array<{ text: string }> };

function registerReplay(dir: string) {
  const handlers = new Map<string, (args: ReplayArgs) => Promise<ReplayResult>>();
  const server = {
    tool: (name: string, ...args: unknown[]) => {
      handlers.set(name, args.at(-1) as (args: ReplayArgs) => Promise<ReplayResult>);
    },
  } as unknown as McpServer;
  applyToolPolicy(server, 20);
  registerPcapTools(server, { pcapDir: dir, allowMutation: true } as SuricataConfig);
  return handlers;
}

afterEach(() => { vi.useRealTimers(); vi.resetAllMocks(); });

it("holds both offline replay slots until their aborted local children close", async () => {
  const dir = await mkdtemp(join(tmpdir(), "offline-pcap-"));
  const children: EventEmitter[] = [];
  try {
    await writeFile(join(dir, "synthetic.pcap"), "inert fixture");

    const started = Promise.withResolvers<void>();
    const aborted = vi.fn();
    vi.mocked(execFile).mockImplementation(((_file, _args, options, callback) => {
      const child = new EventEmitter();
      children.push(child);
      if (children.length === 2) started.resolve();
      // Node may report AbortError before its process and pipes have closed.
      Object.assign(child, {
        exitCode: null,
        signalCode: null,
        kill(signal: string) {
          expect(signal).toBe("SIGKILL");
          aborted();
          callback(new Error("Aborted"), "", "");
        },
      });
      expect(options.killSignal).toBe("SIGKILL");
      expect(options.timeout).toBe(50_000);
      return child;
    }) as typeof execFile);

    const run = registerReplay(dir).get("pcap_replay_zeek")!;
    const replayArgs = { filename: "synthetic.pcap", confirm: true } as const;

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const first = run(replayArgs);
    const second = run(replayArgs);
    await started.promise;
    await vi.advanceTimersByTimeAsync(20);
    for (const result of [await first, await second]) {
      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain("verify its outcome");
    }
    expect(aborted).toHaveBeenCalledTimes(2);

    const beforeClose = await run(replayArgs);
    expect(beforeClose.isError).toBe(true);
    expect(beforeClose.content[0].text).toContain("Too many concurrent replays");
    expect(execFile).toHaveBeenCalledTimes(2);

    children[0]!.emit("close");
    await vi.advanceTimersByTimeAsync(0);
    vi.mocked(execFile).mockImplementationOnce(((_file, _args, _options, callback) => {
      const child = new EventEmitter();
      queueMicrotask(() => {
        callback(null, "synthetic output", "");
        child.emit("close");
      });
      return child;
    }) as typeof execFile);
    const afterClose = await run(replayArgs);
    expect(afterClose.isError).toBeUndefined();
    expect(JSON.parse(afterClose.content[0].text)).toMatchObject({ status: "completed", stdout: "synthetic output" });
    expect(execFile).toHaveBeenCalledTimes(3);
  } finally {
    for (const child of children) child.emit("close");
    await rm(dir, { recursive: true, force: true });
  }
});


it("does not start offline replay when a file check finishes after the deadline", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
  const fileCheck = Promise.withResolvers<Awaited<ReturnType<typeof stat>>>();
  vi.mocked(stat).mockReturnValueOnce(fileCheck.promise);
  const run = registerReplay("/example/pcaps").get("pcap_replay_suricata")!;
  const pending = run({ filename: "synthetic.pcap", confirm: true });

  await vi.advanceTimersByTimeAsync(20);
  expect((await pending).isError).toBe(true);
  fileCheck.resolve({} as Awaited<ReturnType<typeof stat>>);
  await vi.advanceTimersByTimeAsync(0);
  expect(execFile).not.toHaveBeenCalled();
});
