import { callSignal, checkCall } from "../call-budget.js";
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { stat, readdir } from "node:fs/promises";
import { join } from "node:path";

export interface ZeekRecord {
  [key: string]: string;
}

export type ZeekLogFormat = "json" | "tsv" | "auto";

export interface ZeekLogMeta {
  format: "json" | "tsv";
  separator: string;
  setSeparator: string;
  emptyField: string;
  unsetField: string;
  path: string;
  fields: string[];
  types: string[];
}

function parseSeparator(raw: string): string {
  return raw.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

export function parseZeekHeader(lines: string[]): ZeekLogMeta {
  const meta: ZeekLogMeta = {
    format: "tsv",
    separator: "\t",
    setSeparator: ",",
    emptyField: "(empty)",
    unsetField: "-",
    path: "",
    fields: [],
    types: [],
  };

  for (const line of lines) {
    if (!line.startsWith("#")) break;
    if (line.startsWith("#separator")) {
      meta.separator = parseSeparator(line.split(" ").slice(1).join(" ").trim());
    } else if (line.startsWith("#set_separator")) {
      meta.setSeparator = line.split(meta.separator)[1] ?? ",";
    } else if (line.startsWith("#empty_field")) {
      meta.emptyField = line.split(meta.separator)[1] ?? "(empty)";
    } else if (line.startsWith("#unset_field")) {
      meta.unsetField = line.split(meta.separator)[1] ?? "-";
    } else if (line.startsWith("#path")) {
      meta.path = line.split(meta.separator)[1] ?? "";
    } else if (line.startsWith("#fields")) {
      meta.fields = line.split(meta.separator).slice(1);
    } else if (line.startsWith("#types")) {
      meta.types = line.split(meta.separator).slice(1);
    }
  }

  return meta;
}

export function parseZeekLine(
  line: string,
  meta: ZeekLogMeta,
): ZeekRecord | null {
  if (line.startsWith("#") || !line.trim()) return null;

  const parts = line.split(meta.separator);
  const record: ZeekRecord = {};

  for (let i = 0; i < meta.fields.length && i < parts.length; i++) {
    const value = parts[i];
    if (value === meta.unsetField || value === meta.emptyField) {
      record[meta.fields[i]] = "";
    } else {
      record[meta.fields[i]] = value;
    }
  }

  return record;
}

function flattenJsonRecord(value: unknown, prefix = "", record: ZeekRecord = {}): ZeekRecord {
  if (value === null || value === undefined) {
    if (prefix) record[prefix] = "";
  } else if (Array.isArray(value)) {
    if (prefix) record[prefix] = value.map((item) => item == null ? "" : String(item)).join(",");
  } else if (typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      flattenJsonRecord(child, prefix ? `${prefix}.${key}` : key, record);
    }
  } else if (typeof value === "boolean" && prefix) {
    record[prefix] = value ? "T" : "F";
  } else if (prefix) {
    record[prefix] = String(value);
  }
  return record;
}

export function parseZeekJsonLine(line: string): ZeekRecord | null {
  if (!line.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(line);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return flattenJsonRecord(parsed);
  } catch {
    return null;
  }
}

export interface ZeekParseOptions {
  format?: ZeekLogFormat;
  filter?: (record: ZeekRecord) => boolean;
  maxRecords?: number;
}

export async function parseZeekFile(
  filePath: string,
  options: ZeekParseOptions = {},
): Promise<{ meta: ZeekLogMeta; records: ZeekRecord[] }> {
  checkCall();
  const exists = await stat(filePath).catch(() => null);
  const signal = callSignal();
  if (!exists) return { meta: parseZeekHeader([]), records: [] };

  const stream = createReadStream(filePath);
  const rl = createInterface({ input: stream, crlfDelay: Infinity, signal });

  const headerLines: string[] = [];
  let detectedFormat: "json" | "tsv" | null = null;
  const records: ZeekRecord[] = [];
  let meta: ZeekLogMeta | null = null;
  const max = options.maxRecords ?? Infinity;
  const requestedFormat = options.format ?? "auto";

  try {
    for await (const line of rl) {
      checkCall();
      const trimmedLine = line.trimStart();
      if (!detectedFormat && line.trim() && !trimmedLine.startsWith("#")) {
        detectedFormat = trimmedLine.startsWith("{") ? "json" : "tsv";
        const format = requestedFormat === "auto" ? detectedFormat : requestedFormat;
        if (format !== detectedFormat) {
          throw new Error(`Zeek log format mismatch: detected ${detectedFormat.toUpperCase()} but ZEEK_LOG_FORMAT is ${format.toUpperCase()}. Set ZEEK_LOG_FORMAT to ${detectedFormat} or auto.`);
        }
      }
      if (trimmedLine.startsWith("#")) {
        headerLines.push(trimmedLine);
        continue;
      }
      if (!line.trim()) continue;

      if (!meta) {
        meta = parseZeekHeader(headerLines);
        meta.format = detectedFormat ?? "tsv";
      }

      if (records.length >= max) break;

      const record = meta.format === "json" ? parseZeekJsonLine(line) : parseZeekLine(line, meta);
      if (!record) continue;

      if (options.filter && !options.filter(record)) continue;

      records.push(record);
    }
  } finally {
    rl.close();
    stream.destroy();
  }
  checkCall();

  if (!meta) {
    const hasTsvHeader = headerLines.some((header) => header.startsWith("#separator") || header.startsWith("#fields"));
    if (hasTsvHeader && requestedFormat === "json") {
      throw new Error("Zeek log format mismatch: detected TSV but ZEEK_LOG_FORMAT is JSON. Set ZEEK_LOG_FORMAT to tsv or auto.");
    }
    meta = parseZeekHeader(headerLines);
    meta.format = requestedFormat === "auto" ? (hasTsvHeader ? "tsv" : meta.format) : requestedFormat;
  }

  return { meta, records };
}

export async function findZeekLog(
  zeekLogsDir: string,
  logName: string,
): Promise<string | null> {
  checkCall();
  try {
    const entries = await readdir(zeekLogsDir);
    checkCall();
    if (entries.includes(logName)) {
      return join(zeekLogsDir, logName);
    }
    const currentDir = join(zeekLogsDir, "current");
    const currentExists = await stat(currentDir).catch(() => null);
    checkCall();
    if (currentExists) {
      const currentEntries = await readdir(currentDir);
      checkCall();
      if (currentEntries.includes(logName)) {
        return join(currentDir, logName);
      }
    }
    return null;
  } catch {
    checkCall();
    return null;
  }
}

export function zeekTsToIso(ts: string): string {
  if (!ts.trim()) return "";
  const num = Number(ts);
  const date = Number.isFinite(num) ? new Date(num * 1000) : new Date(ts);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}

export function zeekTsToEpoch(ts: string): number {
  if (!ts.trim()) return NaN;
  const num = Number(ts);
  return Number.isFinite(num) ? num : new Date(ts).getTime() / 1000;
}
