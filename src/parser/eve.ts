import { callSignal, checkCall } from "../call-budget.js";
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { createGunzip } from "node:zlib";
import { stat, readdir } from "node:fs/promises";
import { basename, join } from "node:path";
import type { EveEvent, EventType, TimeRange } from "../types.js";
import { inTimeRange } from "../query/filters.js";

export interface ParseOptions {
  eventTypes?: EventType[];
  timeRange?: TimeRange;
  maxEvents?: number;
}

function isGzip(filePath: string): boolean {
  return filePath.endsWith(".gz");
}

function matchesTimeRange(timestamp: string, timeRange: TimeRange): boolean {
  return inTimeRange(timestamp, timeRange.timeFrom, timeRange.timeTo);
}

export async function parseEveFile(
  filePath: string,
  options: ParseOptions = {},
): Promise<EveEvent[]> {
  const events: EveEvent[] = [];
  const max = Math.floor(options.maxEvents ?? Infinity);
  if (max <= 0) return [];
  const bounded = Number.isFinite(max);
  let next = 0;
  let count = 0;

  await streamEveFile(filePath, options, (event) => {
    if (!bounded) {
      events.push(event);
      return;
    }
    events[next] = event;
    next = (next + 1) % max;
    count = Math.min(count + 1, max);
  });

  checkCall();
  if (!bounded) return events.reverse();
  const newestFirst: EveEvent[] = [];
  for (let offset = 1; offset <= count; offset++) {
    newestFirst.push(events[(next - offset + max) % max]);
  }
  return newestFirst;
}

export async function streamEveFile(
  filePath: string,
  options: ParseOptions,
  callback: (event: EveEvent) => boolean | void,
): Promise<void> {
  checkCall();
  const exists = await stat(filePath).catch(() => null);
  const signal = callSignal();
  if (!exists) return;

  const source = createReadStream(filePath);
  const unzip = isGzip(filePath) ? createGunzip() : undefined;
  if (unzip) source.on("error", (error) => unzip.destroy(error));
  const input = unzip ? source.pipe(unzip) : source;
  const rl = createInterface({ input, crlfDelay: Infinity, signal });

  try {
    for await (const line of rl) {
      checkCall();
      if (!line.trim()) continue;

      let parsed: EveEvent;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }

      if (
        options.eventTypes &&
        !options.eventTypes.includes(parsed.event_type)
      ) {
        continue;
      }

      if (
        options.timeRange &&
        parsed.timestamp &&
        !matchesTimeRange(parsed.timestamp, options.timeRange)
      ) {
        continue;
      }

      const shouldContinue = callback(parsed);
      if (shouldContinue === false) break;
    }
    checkCall();
  } finally {
    rl.close();
    source.destroy();
    unzip?.destroy();
  }
}

export async function findEveFiles(
  archiveDir: string,
  primaryFile: string,
): Promise<string[]> {
  const files: string[] = [];

  checkCall();
  const primaryExists = await stat(primaryFile).catch(() => null);
  checkCall();
  if (primaryExists) {
    files.push(primaryFile);
  }

  try {
    const dirEntries = await readdir(archiveDir);
    for (const entry of dirEntries) {
      const full = join(archiveDir, entry);
      if (full === primaryFile) continue;
      if (entry.startsWith("eve") && /^eve.*\.json(?:[.-].*)?(?:\.gz)?$/.test(entry)) {
        files.push(full);
      }
    }
  } catch {
    // Archive dir may not exist
  }

  checkCall();
  const fileInfo = (await Promise.all(
    files.map(async (file) => {
      checkCall();
      const metadata = await stat(file).catch(() => null);
      checkCall();
      if (!metadata) return null;
      const name = basename(file);
      const dated = /[.-](\d{4})-?(\d{2})-?(\d{2})(?:\.json)?(?:\.gz)?$/.exec(name);
      const rotation = dated ? null : /\.(\d+)(?:\.gz)?$/.exec(name);
      return {
        file,
        name,
        modified: metadata.mtimeMs,
        rotation: rotation ? Number(rotation[1]) : null,
        date: dated ? Number(`${dated[1]}${dated[2]}${dated[3]}`) : null,
        primary: file === primaryFile,
      };
    }),
  )).filter((info): info is NonNullable<typeof info> => info !== null);

  checkCall();
  return fileInfo
    .sort((a, b) => {
      if (a.primary !== b.primary) return a.primary ? -1 : 1;
      if (a.rotation !== null || b.rotation !== null) {
        if (a.rotation === null) return 1;
        if (b.rotation === null) return -1;
        if (a.rotation !== b.rotation) return a.rotation - b.rotation;
      } else if (a.date !== null || b.date !== null) {
        if (a.date === null) return 1;
        if (b.date === null) return -1;
        if (a.date !== b.date) return b.date - a.date;
      } else if (a.modified !== b.modified) {
        return b.modified - a.modified;
      }
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    })
    .map(({ file }) => file);
}

export async function parseEveFiles(
  files: string[],
  options: ParseOptions = {},
): Promise<EveEvent[]> {
  const allEvents: EveEvent[] = [];
  const max = options.maxEvents ?? Infinity;

  for (const file of files) {
    checkCall();
    if (allEvents.length >= max) break;

    const remaining = max - allEvents.length;
    const events = await parseEveFile(file, {
      ...options,
      maxEvents: remaining,
    });
    checkCall();
    allEvents.push(...events);
  }

  return allEvents;
}
