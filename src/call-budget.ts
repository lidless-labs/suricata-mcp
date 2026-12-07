import { AsyncLocalStorage } from "node:async_hooks";
import { getStreamableHttpPostBudget } from "@lidless-labs/effect-operator-kit/streamable-http";

export const TOOL_DEADLINE_MS = 55_000;

interface CallBudget {
  signal: AbortSignal;
  check(): void;
}

const currentCall = new AsyncLocalStorage<CallBudget>();

export function checkCall(): void {
  currentCall.getStore()?.check();
}

export function getCallBudget(): CallBudget | undefined {
  const budget = currentCall.getStore();
  budget?.check();
  return budget;
}

export function callSignal(): AbortSignal | undefined {
  return getCallBudget()?.signal;
}

/** Use the HTTP POST budget if present. Stdio starts its budget at dispatch. */
export async function runToolCall<T>(
  durationMs: number,
  requestSignal: AbortSignal | undefined,
  run: (budget: CallBudget) => Promise<T>,
  interrupted: () => T,
): Promise<T> {
  const http = getStreamableHttpPostBudget();
  const local = new AbortController();
  const started = performance.now();
  const httpRemaining = http?.remainingMs();
  // Leave time for the transport to deliver the tool's timeout guidance before
  // the POST sends its own generic deadline error.
  const duration = httpRemaining === undefined
    ? durationMs
    : Math.min(durationMs, httpRemaining - Math.min(1_000, httpRemaining / 10));
  const expires = started + duration;
  const expire = () => local.abort(new DOMException("Tool call deadline exceeded", "TimeoutError"));
  const signals = [local.signal];
  if (requestSignal) signals.push(requestSignal);
  if (http) signals.push(http.signal);
  const signal = AbortSignal.any(signals);
  const budget: CallBudget = {
    signal,
    check() {
      if (performance.now() >= expires) expire();
      http?.remainingMs();
      signal.throwIfAborted();
    },
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tick = () => {
    const remaining = expires - performance.now();
    if (remaining <= 0) expire();
    else timer = setTimeout(tick, Math.ceil(remaining));
  };
  tick();

  let onAbort: () => void = () => {};
  try {
    budget.check();
    const stopped = new Promise<T>((resolve) => {
      onAbort = () => resolve(interrupted());
      signal.addEventListener("abort", onAbort, { once: true });
    });
    // Waiting ends on interruption. The handler retains ownership of any
    // in-flight local cleanup and must check the budget before starting work.
    return await Promise.race([currentCall.run(budget, () => run(budget)), stopped]);
  } catch (error) {
    if (signal.aborted) return interrupted();
    throw error;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", onAbort);
  }
}
