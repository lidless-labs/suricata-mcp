import { z } from "zod";

export function matchesCidr(ip: string, cidr: string): boolean {
  if (!cidr.includes("/")) {
    return ip === cidr;
  }

  const [subnet, prefixStr] = cidr.split("/");
  const prefix = parseInt(prefixStr, 10);

  const ipNum = ipToNumber(ip);
  const subnetNum = ipToNumber(subnet);
  if (ipNum === null || subnetNum === null) return false;

  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (subnetNum & mask);
}

function ipToNumber(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;

  let result = 0;
  for (const part of parts) {
    const num = parseInt(part, 10);
    if (isNaN(num) || num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

export function matchesPartial(value: string, pattern: string): boolean {
  return value.toLowerCase().includes(pattern.toLowerCase());
}

export function matchesWildcard(value: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

export function parseTimestamp(timestamp: string): number | null {
  // Date.parse compares at millisecond precision, including for fractional seconds.
  const normalized = timestamp.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const parsed = Date.parse(normalized);
  return Number.isNaN(parsed) ? null : parsed;
}

const timeBoundCache = new Map<string, { from: number | null; to: number | null }>();

function parseTimeBounds(timeFrom?: string, timeTo?: string) {
  const key = JSON.stringify([timeFrom ?? null, timeTo ?? null]);
  const cached = timeBoundCache.get(key);
  if (cached) {
    timeBoundCache.delete(key);
    timeBoundCache.set(key, cached);
    return cached;
  }

  const bounds = {
    from: timeFrom ? parseTimestamp(timeFrom) : null,
    to: timeTo ? parseTimestamp(timeTo) : null,
  };
  timeBoundCache.set(key, bounds);
  if (timeBoundCache.size > 64) {
    const oldest = timeBoundCache.keys().next().value;
    if (oldest !== undefined) timeBoundCache.delete(oldest);
  }
  return bounds;
}

export const timeBoundSchema = z.string().refine(
  (value) =>
    /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) &&
    parseTimestamp(value) !== null,
  "Invalid timestamp: expected ISO 8601 date-time with Z or a numeric UTC offset",
);

export function inTimeRange(
  timestamp: string,
  timeFrom?: string,
  timeTo?: string,
): boolean {
  const instant = parseTimestamp(timestamp);
  if (instant === null) return !timeFrom && !timeTo;

  const { from, to } = parseTimeBounds(timeFrom, timeTo);
  if (timeFrom && from === null) return false;
  if (timeTo && to === null) return false;
  if (from !== null && instant < from) return false;
  if (to !== null && instant > to) return false;
  return true;
}

export function matchesIp(
  eventIp: string | undefined,
  filterIp: string,
): boolean {
  if (!eventIp) return false;
  return matchesCidr(eventIp, filterIp);
}
