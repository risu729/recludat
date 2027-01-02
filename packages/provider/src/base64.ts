type Alphabet = "base64" | "base64url";

/**
 * Decode one alphabet without its padding. The text must be canonical: no whitespace, no
 * one-character final chunk and zero trailing bits. Anything else is rejected, not reinterpreted.
 */
function decode(body: string, alphabet: Alphabet): Uint8Array<ArrayBuffer> | undefined {
  const pattern = alphabet === "base64" ? /^[A-Za-z0-9+/]*$/u : /^[A-Za-z0-9_-]*$/u;
  if (!pattern.test(body)) return undefined;
  try {
    // Strict decoding needs the padding back.
    return Uint8Array.fromBase64(body.padEnd(Math.ceil(body.length / 4) * 4, "="), {
      alphabet,
      lastChunkHandling: "strict",
    });
  } catch {
    return undefined;
  }
}

/**
 * Take off at most two `=`. Any further one stays in the body and fails the alphabet check. A regex
 * like /=+$/ would backtrack quadratically on a long run of `=` before another character.
 */
function withoutPadding(value: string): string {
  return value.slice(0, value.length - (value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0));
}

/** Canonical padded standard base64, as Bitwarden stores keys, hashes and EncString parts. */
export function decodeBase64(value: string): Uint8Array<ArrayBuffer> | undefined {
  if (typeof value !== "string" || value.length % 4 !== 0) return undefined;
  return decode(withoutPadding(value), "base64");
}

/** Canonical unpadded base64url, as in JWT segments. */
export function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> | undefined {
  return typeof value === "string" ? decode(value, "base64url") : undefined;
}

/**
 * Decode Bitwarden's base64 storage of passkeys in either the URL-safe or standard alphabet, with
 * optional padding. This is stricter than Bitwarden's tolerant decoder: mixed alphabets and bad
 * padding are rejected.
 */
export function decodeBitwardenBase64(value: string): Uint8Array<ArrayBuffer> | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > 1_400_000) return undefined;
  const body = withoutPadding(value);
  if (body !== value && value.length % 4 !== 0) return undefined;
  return decode(body, /[-_]/u.test(body) ? "base64url" : "base64");
}
