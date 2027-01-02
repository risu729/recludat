import { describe, expect, it } from "vitest";
import { instantOf, serverInstant } from "./instant";

describe("server dates", () => {
  it("reads zoned dates with up to nine fractional digits", () => {
    for (const [text, time] of [
      ["2026-02-28T23:59:59Z", "2026-02-28T23:59:59Z"],
      ["2024-02-29T00:00:00.1234567Z", "2024-02-29T00:00:00.1234567Z"],
      ["2026-01-01T09:00:00.123456789+09:00", "2026-01-01T00:00:00.123456789Z"],
    ] as const)
      expect(serverInstant(text)?.toString(), text).toBe(time);
  });

  it("rejects dates that do not exist and every other form", () => {
    for (const text of [
      "2026-02-29T00:00:00Z",
      "2026-02-30T00:00:00Z",
      "2026-13-01T00:00:00Z",
      "2026-01-01T24:00:00Z",
      "2026-01-01T00:00:60Z",
      "2026-01-01T00:00:00",
      "2026-01-01T00:00:00.1234567890Z",
      "2026-01-01T00:00Z",
      "2026-01-01 00:00:00Z",
      "2026-01-01T00:00:00+0900",
      "2026-01-01T00:00:00Z[UTC]",
      " 2026-01-01T00:00:00Z",
      "",
    ])
      expect(serverInstant(text), text).toBeUndefined();
    expect(instantOf("2026-02-29T00:00:00Z")).toBeUndefined();
  });
});
