// Private storage and one-grant delivery use distinct, closed JWE profiles.
// Context is an opaque caller-computed binding, not a claim from the envelope.
import {
  CompactEncrypt,
  base64url,
  compactDecrypt,
  exportJWK,
  generateKeyPair,
  importJWK,
} from "jose";
import { check, concealed, exact } from "./wire.mjs";

const utf8 = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const small = { maxBody: 128 * 1024, maxCompact: 192 * 1024 };
const storage = { ...small, alg: "dir", typ: "recludat-storage-v1+jwe" };
// One old item from the provider, kept before it is overwritten.
const archive = {
  alg: "dir",
  typ: "recludat-version-v1+jwe",
  maxBody: 1024 * 1024,
  maxCompact: 1536 * 1024,
};
const delivery = { ...small, alg: "ECDH-ES", typ: "recludat-enrollment-v1+jwe" };
const response = {
  alg: "ECDH-ES",
  typ: "recludat-owner-response-v1+jwe",
  maxBody: 16 * 1024 * 1024,
  maxCompact: 22 * 1024 * 1024,
};

async function guarded(operation) {
  try {
    return await operation();
  } catch (error) {
    // No JOSE diagnostics, input excerpts or key material cross this boundary.
    throw concealed(error);
  }
}

function decode(text, size) {
  check(typeof text === "string" && text.length === Math.ceil((size * 4) / 3));
  const bytes = base64url.decode(text);
  check(bytes.length === size && base64url.encode(bytes) === text);
  return bytes;
}

async function storageKey(key, usage) {
  const raw = decode(key, 32);
  try {
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
  } finally {
    raw.fill(0);
  }
}

function recipientKey(key, privatePart) {
  const names = ["kty", "crv", "x", "y"];
  if (privatePart) names.push("d");
  exact(key, names);
  jsonValue(key, { remaining: 512 });
  check(key.kty === "EC" && key.crv === "P-256");
  decode(key.x, 32);
  decode(key.y, 32);
  if (privatePart) decode(key.d, 32).fill(0);
  return { ...key };
}

async function header(profile, role, context) {
  check(role === "sync" || role === "vault");
  check(typeof context === "string" && context.length <= 512 && context.isWellFormed());
  const bytes = utf8.encode(context);
  check(bytes.length > 0 && bytes.length <= 512);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return {
    alg: profile.alg,
    enc: "A256GCM",
    typ: profile.typ,
    role,
    ctx: base64url.encode(new Uint8Array(digest)),
  };
}

// Accept JSON data only. Forbid lossy serialization, accessors and hazardous
// property names before transferring the result to a consumer.
function jsonValue(value, budget, depth = 0) {
  budget.remaining -= 1;
  check(depth <= 64 && budget.remaining >= 0);
  if (value === undefined && budget.normalize && depth > 0) return;
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "number") {
    check(Number.isFinite(value) && !Object.is(value, -0));
    return;
  }
  if (typeof value === "string") {
    budget.remaining -= value.length;
    check(budget.remaining >= 0 && value.isWellFormed());
    return;
  }
  check(typeof value === "object");
  const array = Array.isArray(value);
  const prototype = Object.getPrototypeOf(value);
  check(
    array ? prototype === Array.prototype : prototype === Object.prototype || prototype === null,
  );
  const names = Object.keys(value);
  if (array) check(names.length === value.length);
  check(Reflect.ownKeys(value).length === names.length + (array ? 1 : 0));
  for (const [index, name] of names.entries()) {
    check(
      array
        ? name === String(index)
        : name.isWellFormed() && !["__proto__", "constructor", "prototype"].includes(name),
    );
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    check(Object.hasOwn(descriptor, "value"));
    if (!array && budget.normalize && descriptor.value === undefined) continue;
    if (!array) budget.remaining -= name.length;
    jsonValue(descriptor.value, budget, depth + 1);
  }
}

function parse(bytes) {
  const text = decoder.decode(bytes);
  const value = JSON.parse(text);
  jsonValue(value, { remaining: bytes.length });
  // Only this module's serialization, including a single value per key.
  check(JSON.stringify(value) === text);
  return value;
}

function validateCompact(compact, expected, { maxBody, maxCompact }) {
  check(typeof compact === "string" && compact.length <= maxCompact);
  const parts = compact.split(".", 6);
  check(parts.length === 5 && parts[1] === "");
  const [protectedPart, , iv, body, tag] = parts;
  check(protectedPart.length <= 1024 && body.length > 0);
  const actual = parse(decode(protectedPart, Math.floor((protectedPart.length * 3) / 4)));
  const keys = Object.keys(expected);
  if (expected.alg === delivery.alg) keys.push("epk");
  exact(actual, keys);
  for (const [key, required] of Object.entries(expected)) check(actual[key] === required);
  if (expected.alg === delivery.alg) recipientKey(actual.epk, false);
  decode(iv, 12);
  decode(tag, 16);
  const size = Math.floor((body.length * 3) / 4);
  // Check canonical padding bits without allocating another copy of a
  // multi-megabyte ciphertext. JOSE decodes the body during decryption.
  const tail = body.length % 4;
  check(size <= maxBody && tail !== 1 && /^[A-Za-z0-9_-]+$/u.test(body));
  if (tail) decode(body.slice(-tail), tail - 1);
}

function serialize(profile, value) {
  const { maxBody } = profile;
  // Only owner responses may originate from a plain object with omitted
  // optional fields. JSON.stringify drops those fields, like the provider.
  jsonValue(value, { remaining: maxBody, normalize: profile === response });
  const text = JSON.stringify(value);
  check(text.length <= maxBody);
  return utf8.encode(text);
}

async function encrypt(profile, key, role, context, value) {
  const { maxBody, maxCompact } = profile;
  const bytes = serialize(profile, value);
  try {
    check(bytes.length <= maxBody);
    const protectedHeader = await header(profile, role, context);
    const compact = await new CompactEncrypt(bytes)
      .setProtectedHeader(protectedHeader)
      .encrypt(await key());
    check(compact.length <= maxCompact);
    return compact;
  } finally {
    bytes.fill(0);
  }
}

async function decrypt(profile, key, role, context, compact) {
  const expected = await header(profile, role, context);
  // Bound all inputs before key agreement. JOSE authenticates these same
  // protected bytes. Never resolve a key, algorithm or location from a claim.
  validateCompact(compact, expected, profile);
  const { plaintext } = await compactDecrypt(compact, await key(), {
    keyManagementAlgorithms: [profile.alg],
    contentEncryptionAlgorithms: [expected.enc],
  });
  try {
    check(plaintext.length <= profile.maxBody);
    return parse(plaintext);
  } finally {
    plaintext.fill(0);
  }
}

export function protect(key, role, purpose, value) {
  return guarded(() => encrypt(storage, () => storageKey(key, "encrypt"), role, purpose, value));
}

export function unprotect(key, role, purpose, compact) {
  return guarded(() => decrypt(storage, () => storageKey(key, "decrypt"), role, purpose, compact));
}

export function protectVersion(key, purpose, value) {
  return guarded(() => encrypt(archive, () => storageKey(key, "encrypt"), "sync", purpose, value));
}

export function unprotectVersion(key, purpose, compact) {
  return guarded(() =>
    decrypt(archive, () => storageKey(key, "decrypt"), "sync", purpose, compact),
  );
}

// One recipient per grant. The issuer must protect the private JWK before
// persistence, enforce expiry/one use, and discard it when the grant ends.
export function recipient() {
  return guarded(async () => {
    const pair = await generateKeyPair(delivery.alg, { crv: "P-256", extractable: true });
    return {
      publicKey: recipientKey(await exportJWK(pair.publicKey), false),
      privateKey: recipientKey(await exportJWK(pair.privateKey), true),
    };
  });
}

function send(profile, publicKey, role, context, value) {
  return guarded(() => {
    // Bind the caller's recipient at admission, before the first await.
    const key = recipientKey(publicKey, false);
    return encrypt(profile, () => importJWK(key, profile.alg), role, context, value);
  });
}

function receive(profile, privateKey, role, context, compact) {
  return guarded(() => {
    const key = recipientKey(privateKey, true);
    return decrypt(profile, () => importJWK(key, profile.alg), role, context, compact);
  });
}

export function seal(publicKey, role, context, value) {
  return send(delivery, publicKey, role, context, value);
}

export function unseal(privateKey, role, context, compact) {
  return receive(delivery, privateKey, role, context, compact);
}

// Only an answer to the owner can carry a large provider response. Reusing a role,
// context or key cannot make that profile valid as an enrollment request.
export function sealResponse(publicKey, context, data) {
  return send(response, publicKey, "sync", context, data);
}

export function unsealResponse(privateKey, context, compact) {
  return receive(response, privateKey, "sync", context, compact);
}
