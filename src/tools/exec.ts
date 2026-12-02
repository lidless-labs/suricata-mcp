import { execFile } from "node:child_process";
import { addAbortListener } from "node:events";
import { callSignal } from "../call-budget.js";

/** Run an argv array without a shell; keep ownership until the child closes. */
export function execFileAsync(
  file: string,
  args: string[],
  options?: { timeout: number },
): Promise<{ stdout: string; stderr: string }> {
  const signal = callSignal();
  return new Promise((resolve, reject) => {
    let result: { stdout: string; stderr: string };
    let failure: Error | null;
    const child = execFile(
      file,
      args,
      { ...(signal ? undefined : options), killSignal: "SIGKILL" },
      (error, stdout, stderr) => {
        failure = error;
        result = { stdout, stderr };
      },
    );
    // execFile does not forward its timeout killSignal to the AbortSignal
    // path in Node 22. Signal the owned child explicitly and wait for close.
    const cancellation = signal && addAbortListener(signal, () => {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    });
    child.once("close", () => {
      cancellation?.[Symbol.dispose]();
      if (failure) reject(failure);
      else resolve(result);
    });
  });
}
