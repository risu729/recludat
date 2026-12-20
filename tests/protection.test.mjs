import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { test } from "node:test";
import { CompactEncrypt, base64url, decodeProtectedHeader, importJWK } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { chromium } from "playwright";
import { protect, recipient, seal, unprotect, unseal } from "../workers/protection.mjs";
import { fixture, text } from "./runtime.mjs";

const key = () => randomBytes(32).toString("base64url");
const role = "vault";
const context = "grant/合成/one";
const body = { sample: "example-state", nested: [true, null, 13, "日本語"] };
const encode = (text) => new TextEncoder().encode(text);
const rejected = (promise) =>
  assert.rejects(promise, (error) => error.message === "unavailable" && !("cause" in error));

function changePart(compact, index, transform) {
  const parts = compact.split(".");
  parts[index] = transform(parts[index]);
  return parts.join(".");
}

test("Storage JWE binds role and purpose, uses random IVs, and requires a canonical 256-bit key", async () => {
  const secret = key();
  const saved = await protect(secret, role, context, body);
  const next = await protect(secret, role, context, body);
  const header = decodeProtectedHeader(saved);
  assert.equal(header.alg, "dir");
  assert.equal(header.enc, "A256GCM");
  assert.equal(header.typ, "recludat-storage-v1+jwe");
  assert.equal(header.role, role);
  assert.ok(!JSON.stringify(header).includes(context));
  assert.ok(saved.split(".")[2] !== next.split(".")[2]);
  assert.deepEqual(await unprotect(secret, role, context, saved), body);
  await rejected(unprotect(key(), role, context, saved));
  await rejected(unprotect(secret, "sync", context, saved));
  await rejected(unprotect(secret, role, context + "2", saved));
  for (const malformed of [
    null,
    secret + "=",
    secret.slice(0, -1),
    secret + "a",
    "x".repeat(43),
    " ".repeat(43),
  ]) {
    await rejected(protect(malformed, role, context, body));
    await rejected(unprotect(malformed, role, context, saved));
  }
});

test("Delivery separates public and private JWKs and requires the original recipient and grant", async () => {
  const { publicKey, privateKey } = JSON.parse(JSON.stringify(await recipient()));
  const other = await recipient();
  assert.deepEqual(Object.keys(publicKey).sort(), ["crv", "kty", "x", "y"]);
  assert.deepEqual(Object.keys(privateKey).sort(), ["crv", "d", "kty", "x", "y"]);
  assert.equal(publicKey.crv, "P-256");
  assert.ok(publicKey.x !== other.publicKey.x);
  const envelope = await seal(publicKey, role, context, body);
  const another = await seal(publicKey, role, context, body);
  const header = decodeProtectedHeader(envelope);
  assert.equal(header.alg, "ECDH-ES");
  assert.equal(header.enc, "A256GCM");
  assert.equal(header.typ, "recludat-enrollment-v1+jwe");
  assert.ok(header.epk.x !== publicKey.x && header.epk.x !== decodeProtectedHeader(another).epk.x);
  assert.ok(!Object.hasOwn(header.epk, "d"));
  assert.deepEqual(await unseal(privateKey, role, context, envelope), body);
  await rejected(unseal(other.privateKey, role, context, envelope));
  await rejected(unseal(privateKey, "sync", context, envelope));
  await rejected(unseal(privateKey, role, context + "2", envelope));
  await rejected(unprotect(key(), role, context, envelope));
  await rejected(unseal(privateKey, role, context, await protect(key(), role, context, body)));
  await rejected(seal(privateKey, role, context, body));
  await rejected(unseal(publicKey, role, context, envelope));
  for (const changes of [
    { crv: "P-384" },
    { kty: "OKP" },
    { x: "" },
    { y: publicKey.y + "=" },
    { kid: "other" },
  ]) {
    await rejected(seal({ ...publicKey, ...changes }, role, context, body));
    await rejected(unseal({ ...privateKey, ...changes }, role, context, envelope));
  }
});

test("An admitted recipient cannot change while the binding digest is pending", async () => {
  const original = await recipient();
  const alternative = await recipient();
  const supplied = { ...original.publicKey };
  const sending = seal(supplied, role, context, body);
  Object.assign(supplied, alternative.publicKey);
  const packet = await sending;
  await rejected(unseal(alternative.privateKey, role, context, packet));
  const local = { ...original.privateKey };
  const receiving = unseal(local, role, context, packet);
  Object.assign(local, alternative.privateKey);
  assert.deepEqual(await receiving, body);
  await rejected(
    seal(
      {
        ...original.publicKey,
        get x() {
          return alternative.publicKey.x;
        },
      },
      role,
      context,
      body,
    ),
  );
});

test("Both profiles reject malformed or modified compact serialization and oversize inputs", async () => {
  const secret = key();
  const { publicKey, privateKey } = await recipient();
  for (const [encrypt, decrypt] of [
    [
      (r, c, value) => protect(secret, r, c, value),
      (compact) => unprotect(secret, role, context, compact),
    ],
    [
      (r, c, value) => seal(publicKey, r, c, value),
      (compact) => unseal(privateKey, role, context, compact),
    ],
  ]) {
    const compact = await encrypt(role, context, body);
    for (const index of [0, 2, 3, 4]) {
      await rejected(
        decrypt(
          changePart(compact, index, (part) => (part.startsWith("A") ? "B" : "A") + part.slice(1)),
        ),
      );
      await rejected(decrypt(changePart(compact, index, (part) => part + "=")));
    }
    for (const malformed of [
      null,
      "",
      compact + ".",
      changePart(compact, 1, () => "AA"),
      "x".repeat(192 * 1024 + 1),
    ]) {
      await rejected(decrypt(malformed));
    }
    for (const badContext of [null, "", "a".repeat(513), "あ".repeat(171), "\ud800"]) {
      await rejected(encrypt(role, badContext, body));
    }
    await rejected(encrypt("browser", context, body));
    const limit = "a".repeat(128 * 1024 - 2);
    assert.ok((await decrypt(await encrypt(role, context, limit))) === limit);
    await encrypt(role, "a".repeat(512), body);
    await rejected(encrypt(role, context, limit + "x"));
    await rejected(encrypt(role, context, "あ".repeat(44_000)));
  }
});

test("Only the pinned header and canonical JSON data are accepted, even when authenticated", async () => {
  const secret = key();
  const header = decodeProtectedHeader(await protect(secret, role, context, body));
  const raw = (bytes, changes = {}) =>
    new CompactEncrypt(bytes)
      .setProtectedHeader({ ...header, ...changes })
      .encrypt(base64url.decode(secret));
  const open = (compact) => unprotect(secret, role, context, compact);
  const encoded = encode(JSON.stringify(body));
  assert.deepEqual(await open(await raw(encoded)), body);
  for (const changes of [
    { typ: "JWT" },
    { kid: "key" },
    { jku: "https://example.test" },
    { role: "other" },
    { ctx: "" },
    { epk: {} },
  ]) {
    await rejected(open(await raw(encoded, changes)));
  }
  const { publicKey, privateKey } = await recipient();
  const { epk, ...transport } = decodeProtectedHeader(await seal(publicKey, role, context, body));
  assert.equal(epk.crv, "P-256");
  const extra = await new CompactEncrypt(encoded)
    .setProtectedHeader({ ...transport, kid: "key" })
    .encrypt(await importJWK(publicKey, "ECDH-ES"));
  await rejected(unseal(privateKey, role, context, extra));
  for (const invalid of [
    new Uint8Array([34, 255, 34]),
    encode('{"a":0,"a":1}'),
    encode('{"__proto__":{"a":1}}'),
    encode('{"a":{"constructor":false}}'),
    encode("1e999"),
    encode('"\\ud800"'),
    encode("\ufeff{}"),
    encode(JSON.stringify("a".repeat(128 * 1024))),
  ]) {
    await rejected(open(await raw(invalid)));
  }
  for (const invalid of [
    new Date(),
    { v: undefined },
    [Number.NaN],
    -0,
    Array(1),
    1n,
    {
      get value() {
        throw new Error("sensitive");
      },
    },
  ]) {
    await rejected(protect(secret, role, context, invalid));
  }
});

// Use in-memory bundles so this runs in both the direct and compiled test
// runners, without serving a private key, a Worker entrypoint or a real grant.
async function bundle(source, platform) {
  const { build } = createRequire(import.meta.url)("esbuild");
  const result = await build({
    stdin: { contents: source, resolveDir: process.cwd() },
    write: false,
    bundle: true,
    format: "esm",
    platform,
    mainFields: ["module", "main"],
    target: "es2024",
  });
  return result.outputFiles[0].text;
}

test("Chromium delivers to a workerd recipient whose private key is encrypted at rest", async () => {
  const worker = await bundle(
    `
    import { recipient, protect, unprotect, unseal } from "./workers/protection.mjs";
    let encrypted;
    export default {
      async fetch(request, env) {
        if (request.method === "GET") {
          const { publicKey, privateKey } = await recipient();
          encrypted = await protect(env.PROTECTION_KEY, "sync", "pending/1", privateKey);
          return Response.json(publicKey);
        }
        const saved = encrypted;
        encrypted = null;
        if (!saved) return new Response(null, { status: 403 });
        const privateKey = await unprotect(env.PROTECTION_KEY, "sync", "pending/1", saved);
        const value = await unseal(privateKey, "sync", "grant/1", await request.text());
        return Response.json(value.example === "合成");
      },
    };`,
    "neutral",
  );
  const client = await bundle(
    `
    import { seal } from "./workers/protection.mjs";
    globalThis.send = (key) => seal(key, "sync", "grant/1", { example: "合成" });`,
    "browser",
  );
  const runtime = new Miniflare({
    cf: false,
    log: new Log(LogLevel.ERROR),
    workers: [fixture("enrollment-protection", worker, { PROTECTION_KEY: text(key()) })],
  });
  let browser;
  try {
    const url = "https://owner.example.test/";
    const issued = await runtime.dispatchFetch(url);
    assert.equal(issued.status, 200);
    const publicKey = await issued.json();
    assert.ok(!Object.hasOwn(publicKey, "d"));
    browser = await chromium.launch({
      channel: "chromium",
      args: ["--host-resolver-rules=MAP * ~NOTFOUND"],
    });
    const page = await browser.newPage({ serviceWorkers: "block" });
    await page.route("**/*", (route) =>
      route.request().url() === url
        ? route.fulfill({ contentType: "text/html", body: "<!doctype html>" })
        : route.abort(),
    );
    await page.goto(url);
    await page.addScriptTag({ content: client, type: "module" });
    const envelope = await page.evaluate((issuedKey) => globalThis.send(issuedKey), publicKey);
    const result = await runtime.dispatchFetch(url, { method: "POST", body: envelope });
    assert.equal(result.status, 200);
    assert.equal(await result.json(), true);
    const replay = await runtime.dispatchFetch(url, { method: "POST", body: envelope });
    assert.equal(replay.status, 403);
  } finally {
    await browser?.close();
    await runtime.dispose();
  }
});
