// What the database holds of the account, sealed with the key of the Worker. Whoever
// reads the database or a copy of it learns nothing, and a row opens only for the
// purpose that it was sealed for.
import { check, concealed } from "./wire.mjs";

const utf8 = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const ivLength = 12;
const tagLength = 16;
const maxBody = 128 * 1024;
/** One old item of the provider can be larger than everything else. */
export const maxVersion = 1024 * 1024;

// Importing takes longer than sealing a small row.
let cached;
function keyOf(secret) {
  if (cached?.secret !== secret) {
    check(typeof secret === "string" && /^[a-zA-Z0-9_-]{43}$/u.test(secret), "no key");
    const options = { alphabet: "base64url", lastChunkHandling: "strict" };
    const raw = Uint8Array.fromBase64(secret + "=", options);
    const key = crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    cached = { secret, key };
  }
  return cached.key;
}

async function guarded(run) {
  try {
    return await run();
  } catch (error) {
    throw concealed(error);
  }
}

const parameters = (iv, purpose) => {
  check(typeof purpose === "string" && purpose.length > 0 && purpose.isWellFormed());
  return { name: "AES-GCM", iv, additionalData: utf8.encode(purpose) };
};

/** The bytes to store for a JSON value: a random IV, then the ciphertext and its tag. */
export function protect(secret, purpose, value, limit = maxBody) {
  return guarded(async () => {
    check(value !== undefined);
    const body = utf8.encode(JSON.stringify(value));
    check(body.length <= limit, "too large to store");
    const iv = crypto.getRandomValues(new Uint8Array(ivLength));
    const sealed = await crypto.subtle.encrypt(parameters(iv, purpose), await keyOf(secret), body);
    const bytes = new Uint8Array(ivLength + sealed.byteLength);
    bytes.set(iv);
    bytes.set(new Uint8Array(sealed), ivLength);
    return bytes;
  });
}

/** The value again. `stored` is an ArrayBuffer from the database. */
export function unprotect(secret, purpose, stored) {
  return guarded(async () => {
    const bytes = new Uint8Array(stored);
    check(bytes.length > ivLength + tagLength);
    const body = await crypto.subtle.decrypt(
      parameters(bytes.subarray(0, ivLength), purpose),
      await keyOf(secret),
      bytes.subarray(ivLength),
    );
    return JSON.parse(decoder.decode(body));
  });
}
