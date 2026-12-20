import * as v from "valibot";

import { failure, type BitwardenResult } from "./errors.js";

/** Secret-free metadata for one stored passkey. The private key stays encrypted in the item. */
export interface LocalPasskeyCredential {
  readonly connectionId: string;
  readonly userId: string;
  readonly snapshotId: string;
  readonly itemId: string;
  /** Raw credential ID bytes as unpadded base64url. */
  readonly credentialId: string;
  readonly rpId: string;
  /** Raw user handle bytes as unpadded base64url, when stored. */
  readonly userHandle: string | null;
  readonly discoverable: boolean;
  readonly counter: number;
  /** The account name the site stored with the passkey, for display only; cut to 256 characters. */
  readonly userName: string | null;
}

const identifier = v.pipe(v.string(), v.minLength(1), v.maxLength(128));
const uuid = v.pipe(
  v.string(),
  v.uuid(),
  v.transform((value) => value.toLowerCase()),
);
const text = v.pipe(v.string(), v.minLength(1), v.maxLength(1_048_576));
const optionalText = v.nullish(v.pipe(v.string(), v.maxLength(1_048_576)));
// Decrypted passkey metadata from LocalCryptoSession.decryptFido2Credentials, without the key.
const viewSchema = v.object({
  credentialId: text,
  keyType: text,
  keyAlgorithm: text,
  keyCurve: text,
  rpId: text,
  userHandle: optionalText,
  counter: text,
  discoverable: text,
  userName: optionalText,
});
const inputSchema = v.strictObject({
  connectionId: identifier,
  userId: uuid,
  snapshotId: uuid,
  itemId: uuid,
  credentials: v.pipe(v.array(v.unknown()), v.maxLength(1000)),
});
const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
// RP IDs are stored as the canonical ASCII domain they were registered with. A numeric final
// label would make WHATWG URL parsing treat the host as IPv4, so it is rejected below.
const rpIdPattern =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u;
const MAX_COUNTER = 0xff_ff_ff_ff;
// WebAuthn limits: credential IDs to 1023 bytes, user handles to 64 bytes.
const MAX_CREDENTIAL_ID_BYTES = 1023;
const MAX_USER_HANDLE_BYTES = 64;
const MAX_USER_NAME_CHARACTERS = 256;

/**
 * Decode Bitwarden's base64 storage in either the URL-safe or standard alphabet, with optional
 * padding. Pateat is stricter than Bitwarden's tolerant decoder: mixed alphabets, bad padding and
 * non-canonical trailing bits are rejected rather than reinterpreted.
 */
export function decodeBitwardenBase64(value: string): Uint8Array | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > 1_400_000) return undefined;
  const urlSafe = /[-_]/u.test(value);
  if (urlSafe && /[+/]/u.test(value)) return undefined;
  // Take off at most two `=`; any further `=` stays in the body and fails the alphabet check.
  // A regex like /=+$/ would backtrack quadratically on a long run of `=` before another character.
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  if (padding > 0 && value.length % 4 !== 0) return undefined;
  const body = value.slice(0, value.length - padding);
  if (!/^[A-Za-z0-9+/_-]*$/u.test(body)) return undefined;
  try {
    // Strict decoding rejects a one-character final chunk and non-zero trailing bits.
    return Uint8Array.fromBase64(body.padEnd(Math.ceil(body.length / 4) * 4, "="), {
      alphabet: urlSafe ? "base64url" : "base64",
      lastChunkHandling: "strict",
    });
  } catch {
    return undefined;
  }
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
}

/** Bitwarden credential IDs: a GUID for 16 raw bytes, or `b64.` plus base64url bytes. */
export function decodeBitwardenCredentialId(value: string): Uint8Array | undefined {
  if (typeof value !== "string") return undefined;
  if (value.startsWith("b64.")) {
    const bytes = decodeBitwardenBase64(value.slice(4));
    return bytes && bytes.length <= MAX_CREDENTIAL_ID_BYTES ? bytes : undefined;
  }
  if (!guid.test(value)) return undefined;
  return Uint8Array.fromHex(value.replace(/-/gu, ""));
}

/**
 * Map an item's decrypted FIDO2 credential views into strict metadata. The pinned Bitwarden client
 * and SDK private-key accessor use only the first credential, so an item with several is rejected
 * rather than choosing one. A nonzero counter is preserved for the caller to refuse explicitly.
 */
export function mapLocalPasskeyCredentials(
  input: unknown,
): BitwardenResult<readonly LocalPasskeyCredential[]> {
  try {
    const scope = v.safeParse(inputSchema, input);
    if (!scope.success) return failure("invalid-crypto-input");
    const { credentials, ...binding } = scope.output;
    if (credentials.length === 0) return { ok: true, data: Object.freeze([]) };
    if (credentials.length > 1) return failure("unsupported-crypto");
    const view = v.safeParse(viewSchema, credentials[0]);
    if (!view.success) return failure("invalid-crypto-input");
    const credential = view.output;
    if (
      credential.keyType !== "public-key" ||
      credential.keyAlgorithm !== "ECDSA" ||
      credential.keyCurve !== "P-256"
    )
      return failure("unsupported-crypto");
    const credentialId = decodeBitwardenCredentialId(credential.credentialId);
    if (!credentialId) return failure("unsupported-crypto");
    if (!rpIdPattern.test(credential.rpId) || /(?:^|\.)[0-9]+$/u.test(credential.rpId))
      return failure("unsupported-crypto");
    if (credential.discoverable !== "true" && credential.discoverable !== "false")
      return failure("unsupported-crypto");
    if (!/^(?:0|[1-9][0-9]{0,9})$/u.test(credential.counter)) return failure("unsupported-crypto");
    const counter = Number(credential.counter);
    if (counter > MAX_COUNTER) return failure("unsupported-crypto");
    let userHandle: string | null = null;
    if (credential.userHandle != null && credential.userHandle !== "") {
      const bytes = decodeBitwardenBase64(credential.userHandle);
      if (!bytes || bytes.length > MAX_USER_HANDLE_BYTES) return failure("unsupported-crypto");
      userHandle = encodeBase64Url(bytes);
    }
    const discoverable = credential.discoverable === "true";
    // A discoverable credential is returned without an allow list and must identify its account.
    if (discoverable && userHandle === null) return failure("unsupported-crypto");
    return {
      ok: true,
      data: Object.freeze([
        Object.freeze({
          ...binding,
          credentialId: encodeBase64Url(credentialId),
          rpId: credential.rpId,
          userHandle,
          discoverable,
          counter,
          userName: credential.userName
            ? [...credential.userName].slice(0, MAX_USER_NAME_CHARACTERS).join("")
            : null,
        }),
      ]),
    };
  } catch {
    return failure("invalid-crypto-input");
  }
}

/**
 * Decode the SDK-decrypted private key for import inside the signing worker only. This checks
 * only that the bytes form one complete DER SEQUENCE; WebCrypto's PKCS #8 import validates the
 * key structure and curve.
 */
export function decodeLocalPasskeyPrivateKey(value: unknown): BitwardenResult<Uint8Array> {
  if (typeof value !== "string") return failure("invalid-crypto-input");
  const bytes = decodeBitwardenBase64(value);
  // A P-256 PKCS #8 key is a DER SEQUENCE of roughly 67 to 138 bytes.
  if (!bytes || bytes.length < 64 || bytes.length > 256 || bytes[0] !== 0x30)
    return failure("unsupported-crypto");
  const length = bytes[1]!;
  // Keys of this size use the short form or one long-form length byte.
  const declared = length < 0x80 ? length + 2 : length === 0x81 ? bytes[2]! + 3 : -1;
  if (declared !== bytes.length) return failure("unsupported-crypto");
  return { ok: true, data: bytes };
}
