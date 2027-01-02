import { describe, expect, it } from "vitest";
import { decodeBase64, decodeBase64Url, decodeBitwardenBase64 } from "./base64";

describe("canonical base64", () => {
  it("decodes padded standard base64 and rejects any other spelling of it", () => {
    expect(decodeBase64("+/8=")).toEqual(Uint8Array.of(0xfb, 0xff));
    expect(decodeBase64("")).toEqual(new Uint8Array());
    for (const value of ["+/8", "+/9=", "-_8=", "+/8==", "+/ 8=", "+/8=\n", "A==="])
      expect(decodeBase64(value), value).toBeUndefined();
  });

  it("decodes unpadded base64url and rejects padding, whitespace and non-zero trailing bits", () => {
    expect(decodeBase64Url("-_8")).toEqual(Uint8Array.of(0xfb, 0xff));
    expect(decodeBase64Url("")).toEqual(new Uint8Array());
    for (const value of ["-_8=", "-_9", "+/8", "A", "-_ 8"])
      expect(decodeBase64Url(value), value).toBeUndefined();
  });
});

describe("Bitwarden's base64 of passkeys", () => {
  it("accepts either Bitwarden base64 alphabet but only canonical encodings", () => {
    expect(decodeBitwardenBase64("-_8")).toEqual(Uint8Array.of(0xfb, 0xff));
    expect(decodeBitwardenBase64("+/8=")).toEqual(Uint8Array.of(0xfb, 0xff));
    expect(decodeBitwardenBase64("+_8")).toBeUndefined();
    expect(decodeBitwardenBase64("-_9")).toBeUndefined();
    expect(decodeBitwardenBase64("-_8==")).toBeUndefined();
    expect(decodeBitwardenBase64("A")).toBeUndefined();
  });

  it("decodes padded and unpadded values alike and rejects other padding", () => {
    const equivalent = {
      "01": ["AQ", "AQ=="],
      "0001": ["AAE", "AAE="],
      fbff: ["-_8", "-_8=", "+/8", "+/8="],
    };
    for (const [hex, values] of Object.entries(equivalent))
      for (const value of values)
        expect(decodeBitwardenBase64(value)).toEqual(Uint8Array.fromHex(hex));
    for (const invalid of ["=", "==", "A===", "AA=A", "AQ=", "AQ===", "AAAA===="])
      expect(decodeBitwardenBase64(invalid)).toBeUndefined();
  });

  it("rejects a long run of padding before another character without backtracking", () => {
    // A trailing-padding regex such as /=+$/ backtracks quadratically on this input.
    const value = `${"=".repeat(1_000_000)}A`;
    for (const decode of [decodeBase64, decodeBase64Url, decodeBitwardenBase64])
      expect(decode(value)).toBeUndefined();
  });
});
