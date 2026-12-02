import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { boundHandler } from "../src/tool-policy.js";
import { execFileAsync } from "../src/tools/exec.js";

it("reaps an inert local child that would otherwise remain running after cancellation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "inert-child-"));
  const ready = join(dir, "ready");
  const controller = new AbortController();
  const finished = Promise.withResolvers<unknown>();
  const run = boundHandler(async (_extra: { signal: AbortSignal }) => {
    try {
      await execFileAsync(process.execPath, ["-e", [
        'const { writeFileSync } = require("node:fs")',
        'process.on("SIGTERM", () => {})',
        'writeFileSync(process.argv[1], String(process.pid))',
        'setInterval(() => {}, 1000)',
        'setTimeout(() => process.exit(1), 2000).unref()',
      ].join("\n"), ready]);
      finished.resolve(undefined);
      return { content: [{ type: "text" as const, text: "unexpected completion" }] };
    } catch (error) {
      finished.resolve(error);
      throw error;
    }
  });

  try {
    const result = run({ signal: controller.signal });
    let pid: number | undefined;
    await vi.waitFor(async () => {
      pid = Number(await readFile(ready, "utf8"));
      expect(pid).toBeGreaterThan(0);
    });
    controller.abort();
    expect((await result).isError).toBe(true);
    expect(await finished.promise).toMatchObject({ signal: "SIGKILL" });
    expect(() => process.kill(pid!, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
  } finally {
    controller.abort();
    await finished.promise;
    await rm(dir, { recursive: true, force: true });
  }
});
