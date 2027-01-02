import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { maxVersion, protect, unprotect } from "../workers/protection.mjs";

const key = () => randomBytes(32).toString("base64url");
const purpose = "item/合成/one";
const body = { sample: "example-state", nested: [true, null, 13, "日本語"] };
const rejected = (promise) =>
  assert.rejects(promise, (error) => error.message === "unavailable" && !("cause" in error));
// As the database gives it back.
const stored = (bytes) => bytes.slice().buffer;

test("A stored value opens only with its key and for its purpose", async () => {
  const secret = key();
  const saved = await protect(secret, purpose, body);
  const next = await protect(secret, purpose, body);
  assert.ok(saved instanceof Uint8Array);
  const text = Buffer.from(saved).toString("latin1");
  for (const plain of ["example-state", "sample", "item/"]) assert.ok(!text.includes(plain));
  // A random IV, the value and its tag.
  const size = Buffer.byteLength(JSON.stringify(body));
  assert.equal(saved.length, 12 + size + 16);
  assert.notDeepEqual(saved.subarray(0, 12), next.subarray(0, 12));
  assert.notDeepEqual(saved.subarray(12), next.subarray(12));
  for (const each of [saved, next])
    assert.deepEqual(await unprotect(secret, purpose, stored(each)), body);
  await rejected(unprotect(key(), purpose, stored(saved)));
  await rejected(unprotect(secret, purpose + "2", stored(saved)));
  // The key that was used last does not stay for another one.
  assert.deepEqual(await unprotect(secret, purpose, stored(saved)), body);
});

test("Only a canonical 256-bit key is accepted", async () => {
  const secret = key();
  const saved = stored(await protect(secret, purpose, body));
  for (const malformed of [
    undefined,
    null,
    "",
    secret + "=",
    secret.slice(0, -1),
    secret + "a",
    "x".repeat(43),
    " ".repeat(43),
  ]) {
    await rejected(protect(malformed, purpose, body));
    await rejected(unprotect(malformed, purpose, saved));
  }
});

test("A changed, cut or missing value does not open", async () => {
  const secret = key();
  const saved = await protect(secret, purpose, body);
  for (const index of [0, 11, 12, saved.length - 17, saved.length - 1]) {
    const changed = saved.slice();
    changed[index] ^= 1;
    await rejected(unprotect(secret, purpose, stored(changed)));
  }
  for (const part of [saved.slice(0, -1), saved.slice(1), saved.slice(0, 28), new Uint8Array()])
    await rejected(unprotect(secret, purpose, stored(part)));
  for (const other of [null, undefined, "text"]) await rejected(unprotect(secret, purpose, other));
});

test("A value has a size limit, and a purpose is always a text", async () => {
  const secret = key();
  const limit = "a".repeat(128 * 1024 - 2);
  const whole = stored(await protect(secret, purpose, limit));
  assert.ok((await unprotect(secret, purpose, whole)) === limit);
  await rejected(protect(secret, purpose, limit + "a"));
  await rejected(protect(secret, purpose, "あ".repeat(44_000)));
  // An old item can be larger.
  const item = stored(await protect(secret, purpose, limit + "a", maxVersion));
  assert.ok((await unprotect(secret, purpose, item)) === limit + "a");
  for (const wrong of [undefined, null, "", "\ud800"]) await rejected(protect(secret, wrong, body));
  await rejected(protect(secret, purpose, undefined));
});
