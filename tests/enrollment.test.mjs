import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { randomBytes } from "node:crypto";
import { chromium } from "playwright";
import { compare, restore } from "./setup.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { keyGeneration } from "./managed.mjs";

const host = "https://owner.example.test";
const pages = new Map([
  [host + "/", ["text/html", '<!doctype html><script src="/owner.mjs" type="module"></script>']],
  [host + "/owner.mjs", ["text/javascript", readFileSync(".build/owner-page.mjs")]],
  [host + "/unlock-worker.mjs", ["text/javascript", readFileSync(".build/unlock-worker.mjs")]],
  [
    host + "/provider.wasm",
    [
      "application/wasm",
      readFileSync("node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm"),
    ],
  ],
]);

async function browserProbe(run) {
  const browser = await chromium.launch({ channel: "chromium" });
  try {
    const context = await browser.newContext({ serviceWorkers: "block" });
    const events = [];
    const workerPaths = [];
    const stopped = [];
    const seen = new Set();
    await context.route("**/*", async (route) => {
      const request = route.request();
      const url = request.url();
      if (
        !pages.has(url) ||
        request.method() !== "GET" ||
        request.postData() !== null ||
        (seen.has(url) && url !== host + "/unlock-worker.mjs")
      ) {
        events.push("unexpected request");
        return route.abort();
      }
      seen.add(url);
      const [contentType, body] = pages.get(url);
      await route.fulfill({
        contentType,
        body,
        headers: {
          "Cache-Control": "no-store",
          "Content-Security-Policy":
            url === host + "/unlock-worker.mjs"
              ? "default-src 'none'; script-src 'wasm-unsafe-eval'"
              : "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'",
        },
      });
    });
    const tab = await context.newPage();
    tab.on("worker", (worker) => {
      workerPaths.push(new URL(worker.url()).pathname);
      stopped.push(new Promise((resolve) => worker.once("close", resolve)));
    });
    tab.on("pageerror", () => events.push("page error"));
    tab.on("console", () => events.push("console"));
    tab.on("websocket", () => events.push("socket"));
    await tab.goto(host);
    await tab.waitForFunction(() => typeof globalThis.probe === "function", undefined, {
      timeout: 10000,
    });
    await run(tab);
    assert.equal(seen.size, pages.size);
    assert.ok(
      workerPaths.length >= 2 && workerPaths.every((path) => path === "/unlock-worker.mjs"),
    );
    let timeout;
    try {
      await Promise.race([
        Promise.all(stopped),
        new Promise((_, reject) => {
          timeout = setTimeout(() => reject(new Error("Unlock Worker stayed alive")), 5000);
        }),
      ]);
    } finally {
      clearTimeout(timeout);
    }
    assert.equal(tab.workers().length, 0);
    const clean = await tab.evaluate(
      async () =>
        !localStorage.length &&
        !sessionStorage.length &&
        !(await indexedDB.databases()).length &&
        !(await caches.keys()).length &&
        !document.cookie,
    );
    assert.equal(clean, true);
    assert.equal((await context.cookies()).length, 0);
    assert.deepEqual(events, []);
  } finally {
    await browser.close();
  }
}

const probe = (tab, grant, envelope, scenario) =>
  tab.evaluate((args) => globalThis.probe(args), { grant, envelope, scenario });

async function issue(prepared) {
  return {
    ownerId: "owner",
    nonce: randomBytes(16).toString("hex"),
    keyGeneration,
    digest: await fingerprint(JSON.stringify(prepared)),
    binding: structuredClone(prepared.binding),
    minimumSecurityVersion: prepared.minimumSecurityVersion,
    expiresAt: Date.now() + 60_000,
  };
}

for (const name of ["v1", "modern", "v2", "org", "empty"]) {
  test("Isolated owner browser unlock and Vault reopen / " + name, () =>
    compare(name === "empty" ? "v1" : name, async ({ prepared: full, enrollment, local }) => {
      const prepared = name === "empty" ? { ...full, ciphers: [] } : full;
      let staged;
      let submissions = 0;
      const grant = await issue(prepared);
      const { ownerId, nonce, keyGeneration, digest, expiresAt } = grant;
      const expected = { ownerId, nonce, keyGeneration, digest, expiresAt, enrollment };
      await browserProbe(async (tab) => {
        await tab.exposeFunction("syntheticVault", (submission) => {
          submissions += 1;
          // Check every field without ever printing key material on failure.
          if (staged || Date.now() >= expiresAt || !isDeepStrictEqual(submission, expected))
            return false;
          staged = submission.enrollment;
          return true;
        });
        assert.deepEqual(await probe(tab, grant, prepared), [true, false]);
        assert.equal(submissions, 1);
        // A new function can retry the grant. Only the authority can reject this replay.
        assert.deepEqual(await probe(tab, grant, prepared), [false, false]);
        assert.equal(submissions, 2);
      });
      // A new provider instance receives only the approved material after the browser is gone.
      const next = await restore(prepared, staged);
      try {
        assert.deepEqual(
          next.items.map((row) => row.id),
          name === "empty" ? [] : local.items.map((row) => row.id),
        );
      } finally {
        next.close();
      }
    }),
  );
}

test("Owner unlock refuses substitution, downgrade, unsupported input and expiry", () =>
  compare("v1", async ({ prepared }) => {
    const grant = await issue(prepared);
    const { binding } = grant;
    let submissions = 0;
    await browserProbe(async (tab) => {
      await tab.exposeFunction("syntheticVault", () => {
        submissions += 1;
        return true;
      });
      for (const change of [
        { binding: { ...binding, userId: crypto.randomUUID() } },
        { binding: { ...binding, profile: { ...binding.profile, connectionId: "other" } } },
        {
          binding: {
            ...binding,
            profile: {
              ...binding.profile,
              environment: { kind: "self-hosted", baseUrl: "https://other.example.test" },
            },
          },
        },
        { binding: { ...binding, email: "other@example.test" } },
        { expiresAt: 0 },
        { binding: { ...binding, accountVersion: "v2" } },
        { digest: "0".repeat(64) },
        { nonce: "" },
        { ownerId: "" },
        { keyGeneration: "" },
        { minimumSecurityVersion: 2 },
      ]) {
        assert.deepEqual(await probe(tab, { ...grant, ...change }, prepared), [false, false]);
      }
      const unknown = { ...prepared, kdf: { unsupported: {} } };
      assert.deepEqual(await probe(tab, await issue(unknown), unknown), [false, false]);
      for (const scenario of ["wrong", "expire"]) {
        assert.deepEqual(await probe(tab, grant, prepared, scenario), [false, false]);
      }
      assert.equal(submissions, 0);
    });
  }));
