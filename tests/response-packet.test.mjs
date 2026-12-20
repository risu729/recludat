import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { decodeProtectedHeader } from "jose";
import { Miniflare, Log, LogLevel } from "miniflare";
import { chromium } from "playwright";
import { recipient, seal, unseal } from "../workers/protection.mjs";
import { sealResponse, unsealResponse } from "../workers/response-packet.mjs";
import { fixture } from "./runtime.mjs";

const MiB = 1024 * 1024;
const binding = "synthetic/sync/response/1";
const unavailable = (promise) => assert.rejects(promise, { message: "unavailable" });

test("An owner response has a fixed, independent, context-bound profile and JSON semantics", async () => {
  const { publicKey, privateKey } = await recipient();
  const data = {
    login: { sample: "response-example", absent: undefined },
    next: [undefined, true],
  };
  const packet = await sealResponse(publicKey, binding, data);
  const header = decodeProtectedHeader(packet);
  assert.equal(header.typ, "recludat-owner-response-v1+jwe");
  assert.equal(header.alg, "ECDH-ES");
  assert.equal(header.enc, "A256GCM");
  assert.equal(header.role, "sync");
  assert.deepEqual(
    await unsealResponse(privateKey, binding, packet),
    JSON.parse(JSON.stringify(data)),
  );
  await unavailable(unsealResponse(privateKey, binding + "2", packet));
  await unavailable(unsealResponse((await recipient()).privateKey, binding, packet));
  await unavailable(unseal(privateKey, "sync", binding, packet));
  await unavailable(
    unsealResponse(privateKey, binding, await seal(publicKey, "sync", binding, { sample: true })),
  );
  await unavailable(seal(publicKey, "sync", binding, data));
  await unavailable(sealResponse(publicKey, "", data));
  await unavailable(sealResponse(privateKey, binding, data));
  await unavailable(sealResponse(publicKey, binding, JSON.parse('{"__proto__":{"value":1}}')));
  await unavailable(unsealResponse(privateKey, binding, packet + "."));
  const parts = packet.split(".");
  parts[3] = (parts[3][0] === "A" ? "B" : "A") + parts[3].slice(1);
  await unavailable(unsealResponse(privateKey, binding, parts.join(".")));
});

test("Only the owner response accepts 16 MiB of serialized UTF-8, with no extra byte", async () => {
  const { publicKey, privateKey } = await recipient();
  const limit = "x".repeat(16 * MiB - 2);
  const packet = await sealResponse(publicKey, binding, limit);
  assert.ok(packet.length < 22 * MiB);
  assert.ok((await unsealResponse(privateKey, binding, packet)) === limit);
  await unavailable(sealResponse(publicKey, binding, limit + "x"));
  await unavailable(sealResponse(publicKey, binding, "あ".repeat(6 * MiB)));
  await unavailable(unsealResponse(privateKey, binding, "x".repeat(22 * MiB + 1)));
  await unavailable(seal(publicKey, "sync", binding, "x".repeat(128 * 1024)));
});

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

test("workerd seals multi-megabyte synthetic sync responses for an isolated browser recipient", async () => {
  const worker = await bundle(
    `
    import { sealResponse } from "./workers/response-packet.mjs";
    export default {
      async fetch(request) {
        const { publicKey, size } = await request.json();
        const ciphers = Array.from({ length: size * 256 - 1 }, (_, i) => ({
          data: String(i).padStart(6, "0") + "x".repeat(4078),
        }));
        const packet = await sealResponse(publicKey, "reply/" + size, { ciphers, missing: undefined });
        return new Response(packet);
      },
    };`,
    "neutral",
  );
  const client = await bundle(
    `
    import { recipient } from "./workers/protection.mjs";
    import { unsealResponse } from "./workers/response-packet.mjs";
    globalThis.receive = async (size) => {
      const { publicKey, privateKey } = await recipient();
      const response = await fetch("/", { method: "POST", body: JSON.stringify({ publicKey, size }) });
      const value = await unsealResponse(privateKey, "reply/" + size, await response.text());
      return value.ciphers.length === size * 256 - 1 && !("missing" in value) &&
        value.ciphers.every(({ data }, i) => data === String(i).padStart(6, "0") + "x".repeat(4078));
    };`,
    "browser",
  );
  const runtime = new Miniflare({
    cf: false,
    log: new Log(LogLevel.ERROR),
    workers: [fixture("synthetic-response", worker, {})],
  });
  let browser;
  try {
    const url = "https://owner.example.test/";
    browser = await chromium.launch({
      channel: "chromium",
      args: ["--host-resolver-rules=MAP * ~NOTFOUND"],
    });
    const page = await browser.newPage({ serviceWorkers: "block" });
    const events = [];
    page.on("console", () => events.push("console"));
    page.on("pageerror", () => events.push("page error"));
    await page.route("**/*", async (route) => {
      const request = route.request();
      if (request.url() !== url) return route.abort();
      if (request.method() === "GET")
        return route.fulfill({ contentType: "text/html", body: "<!doctype html>" });
      const { publicKey, size } = request.postDataJSON();
      assert.deepEqual(Object.keys(publicKey).sort(), ["crv", "kty", "x", "y"]);
      const result = await runtime.dispatchFetch(url, { method: "POST", body: request.postData() });
      assert.equal(result.status, 200);
      const body = await result.text();
      assert.ok(body.length > ((size * MiB - 4096) * 4) / 3 && body.length < 22 * MiB);
      await route.fulfill({ contentType: "text/plain", body });
    });
    await page.goto(url);
    await page.addScriptTag({ content: client, type: "module" });
    for (const size of [2, 4, 16]) {
      assert.ok(await page.evaluate((megabytes) => globalThis.receive(megabytes), size));
    }
    assert.deepEqual(events, []);
  } finally {
    await browser?.close();
    await runtime.dispose();
  }
});
