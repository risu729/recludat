// No provider hosts or exposed Docker ports. Only the CORS rejection test
// uses loopback HTTP. The actual protocol is fulfilled by the offline server
// for Chromium's HTTPS and MV3 contexts and a synthetic Worker fetch.
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { chromium } from "playwright";
import { restore } from "./setup.mjs";
import { assets, extension, policy } from "./enrollment-provider-browser.mjs";
import { admitProviderSession, refreshProvider } from "../enrollment/provider-sync.mjs";

export const vaultwardenOrigin = "https://vaultwarden.example.test";
const prelogin = "/identity/accounts/prelogin/password";
const token = "/identity/connect/token";
const sync = "/api/sync";
const args = ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"];

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return "http://127.0.0.1:" + server.address().port;
}

async function denyForeignOrigin(browser, request) {
  const attempts = [];
  const page = createServer((_, res) => res.end("<!doctype html>"));
  const provider = createServer((req, res) => {
    attempts.push(req.method);
    if (req.method !== "OPTIONS" || req.url !== prelogin) {
      res.writeHead(403).end();
      return;
    }
    try {
      const reply = request(req.url, req);
      res.writeHead(reply.status, reply.headers).end(reply.body);
    } catch {
      attempts.push("failed");
      res.writeHead(500).end();
    }
  });
  try {
    const owner = await listen(page);
    const remote = await listen(provider);
    const tab = await browser.newPage();
    await tab.goto(owner);
    const allowed = await tab.evaluate(async (url) => {
      try {
        await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        return true;
      } catch {
        return false;
      }
    }, remote + prelogin);
    await tab.close();
    assert.equal(allowed, false);
    assert.deepEqual(attempts, ["OPTIONS"]);
    for (const path of [prelogin, token, sync]) {
      const preflight = (origin) =>
        request(path, {
          method: "OPTIONS",
          headers: {
            Origin: origin,
            "Access-Control-Request-Method": path === sync ? "GET" : "POST",
            "Access-Control-Request-Headers": "content-type,device-type,bitwarden-client-version",
          },
        });
      assert.equal(preflight(owner).headers["access-control-allow-origin"], undefined);
      assert.equal(
        preflight(vaultwardenOrigin).headers["access-control-allow-origin"],
        vaultwardenOrigin,
      );
    }
  } finally {
    for (const server of [provider, page]) {
      server.close();
      server.closeAllConnections();
    }
  }
}

async function probe(context, start, request, { email, password }, web) {
  const events = [];
  const paths = [];
  await context.route("**/*", async (route) => {
    try {
      const req = route.request();
      const url = new URL(req.url());
      if (!web && url.protocol === "chrome-extension:") return await route.continue();
      assert.ok(url.origin === vaultwardenOrigin && !url.search);
      const asset = assets.get(url.pathname);
      if (web && asset && req.method() === "GET") {
        const [contentType, body] = asset;
        return await route.fulfill({
          contentType,
          body,
          headers: { "Content-Security-Policy": policy },
        });
      }
      paths.push(url.pathname);
      assert.ok([prelogin, token, sync].includes(url.pathname));
      assert.ok(req.method() === (url.pathname === sync ? "GET" : "POST"));
      const headers = req.headers();
      const body = req.postData();
      assert.ok(!headers.cookie && !headers.referer && !body?.includes(password));
      assert.ok(headers["device-type"] === (web ? "9" : "2"));
      if (url.pathname === token) {
        const form = new URLSearchParams(body);
        assert.ok(form.get("client_id") === (web ? "web" : "browser"));
        assert.ok(form.get("deviceType") === headers["device-type"]);
      }
      return await route.fulfill(request(url.pathname, { headers, body, method: req.method() }));
    } catch {
      events.push("unexpected request");
      return route.abort();
    }
  });
  const tab = await context.newPage();
  tab.on("console", () => events.push("console"));
  tab.on("pageerror", () => events.push("pageerror"));
  await tab.goto(start);
  await tab.waitForFunction(() => typeof globalThis.providerProbe === "function", undefined, {
    timeout: 10_000,
  });
  const input = { connectionId: "isolated", server: vaultwardenOrigin, email, password };
  const run = (pin) =>
    tab.evaluate((args) => globalThis.providerProbe(...args), [input, [], undefined, pin]);
  assert.ok((await run(undefined)).rejected);
  assert.ok((await run("http://127.0.0.1")).rejected);
  if (web) assert.ok((await run("https://other.example.test")).rejected);
  assert.deepEqual(paths, []);
  const outcome = await run(vaultwardenOrigin);
  await tab.close();
  assert.deepEqual(events, []);
  assert.deepEqual(paths, [prelogin, token, sync]);
  assert.ok(outcome.result);
  return outcome.result;
}

async function checkRenewal(request, { session, prepared, enrollment }, account) {
  assert.equal(session.accountVersion, account.accountVersion);
  const order = [];
  const fetch = async (url, init) => {
    const { origin, pathname } = new URL(url);
    assert.ok(origin === vaultwardenOrigin && [token, sync].includes(pathname));
    order.push(pathname);
    const reply = request(pathname, init);
    return new Response(reply.body, reply);
  };
  const pin = { vaultwardenOrigin };
  assert.throws(() => admitProviderSession(session));
  assert.throws(() =>
    admitProviderSession(session, { vaultwardenOrigin: "https://other.example.test" }),
  );
  assert.ok(isDeepStrictEqual(admitProviderSession(session, pin), session));
  let saved;
  const next = await refreshProvider(
    { ...session, expiresAt: 1 },
    {
      ...pin,
      fetch,
      onRotate(rotated) {
        order.push("persist");
        saved = rotated;
        return true;
      },
    },
  );
  assert.deepEqual(order, [token, "persist", sync]);
  assert.ok(isDeepStrictEqual(next.session, saved));
  const active = await refreshProvider(saved, { ...pin, fetch });
  assert.deepEqual(order, [token, "persist", sync, sync]);
  assert.ok(isDeepStrictEqual(prepared, JSON.parse(JSON.stringify(next.prepared))));
  assert.ok(isDeepStrictEqual(next.prepared, active.prepared));
  const vault = await restore(active.prepared, enrollment);
  try {
    assert.ok(vault.items.length === 1 && vault.items[0].id === account.itemId);
  } finally {
    vault.close();
  }
}

export async function checkVaultwardenEnrollment(request, account) {
  const browser = await chromium.launch({ channel: "chromium", args });
  try {
    await denyForeignOrigin(browser, request);
    const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
    const result = await probe(context, vaultwardenOrigin, request, account, true);
    await checkRenewal(request, result, account);
  } finally {
    await browser.close();
  }

  const home = mkdtempSync(join(tmpdir(), "recludat-owner-"));
  let context;
  try {
    extension(home, [vaultwardenOrigin]);
    context = await chromium.launchPersistentContext("", {
      channel: "chromium",
      offline: true,
      args: [...args, "--disable-extensions-except=" + home, "--load-extension=" + home],
    });
    const background =
      context.serviceWorkers()[0] ??
      (await context.waitForEvent("serviceworker", { timeout: 20_000 }));
    const result = await probe(
      context,
      new URL("/test.html", background.url()).href,
      request,
      account,
      false,
    );
    await checkRenewal(request, result, account);
  } finally {
    try {
      await context?.close();
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
}
