import { afterEach, describe, expect, it } from "vitest";
import { getConfig } from "../src/config.js";

const originalZeekLogFormat = process.env.ZEEK_LOG_FORMAT;

afterEach(() => {
  if (originalZeekLogFormat === undefined) delete process.env.ZEEK_LOG_FORMAT;
  else process.env.ZEEK_LOG_FORMAT = originalZeekLogFormat;
});

describe("Zeek log format configuration", () => {
  it.each([
    ["json", "json"],
    ["tsv", "tsv"],
    ["auto", "auto"],
    [" JSON ", "json"],
    ["invalid", "auto"],
  ])("normalizes ZEEK_LOG_FORMAT %j to %s", (value, expected) => {
    process.env.ZEEK_LOG_FORMAT = value;
    expect(getConfig().zeekLogFormat).toBe(expected);
  });
});
