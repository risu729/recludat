import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { chromium } from "playwright";
import { accountUserId, syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { v1Email, v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { derivePasswordAuthentication } from "pateat/packages/bitwarden/src/auth-crypto";
import { admitRelayRequest, relayProvider } from "../enrollment/provider-relay.mjs";
import { admitProviderSession } from "../enrollment/provider-sync.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { AccountStore } from "../workers/state.mjs";
import { connectionId, newTicket } from "../workers/ticket.mjs";
import { finish, relay } from "../workers/vault/enrollment.mjs";
import { database } from "./registered.mjs";
import { rawFixture, requireOk } from "./fixtures.mjs";
import { compare } from "./setup.mjs";
import { assets, policy } from "./enrollment-provider-browser.mjs";

const owner = "https://owner.example.test";
const identity = "https://identity.bitwarden.eu";
const api = "https://api.bitwarden.eu";
const denied = { name: "Error", message: "unavailable" };
const grant = {
  server: "cloud-eu",
  connectionId,
  email: v1Email,
  userId: accountUserId,
};
const claims = { iss: identity, client_id: "web" };

test("The private relay has no arbitrary requests, destinations, secrets, or refresh operation", async () => {
  const password = {
    op: "password",
    email: v1Email,
    deviceIdentifier: crypto.randomUUID(),
    masterPasswordHash: new Uint8Array(32).toBase64(),
  };
  const cases = [
    { op: "refresh", refreshToken: "opaque" },
    { op: "prelogin", email: v1Email, server: "cloud-us" },
    { op: "prelogin", email: v1Email, url: identity },
    { op: "send-email", email: v1Email },
    { ...password, password: crypto.randomUUID() },
    { ...password, deviceName: "untrusted" },
    { ...password, headers: {} },
    { ...password, masterPasswordHash: "unsupported" },
    { ...password, masterPasswordHash: "a".repeat(43) + "=" },
    { ...password, twoFactor: { provider: 7, code: "123456" } },
    { ...password, twoFactor: { provider: 0, code: "123456", remember: true } },
    { ...password, newDeviceOtp: "invalid" },
    { ...password, unused: "x".repeat(25 * 1024) },
    { op: "sync", accessToken: "opaque" },
    { op: "sync", accessToken: syntheticJwt(claims) },
    { op: "sync", body: "{}" },
  ];
  for (const request of cases) assert.throws(() => admitRelayRequest(request), denied);
  let attempts = 0;
  const fetch = async () => {
    attempts++;
    return Response.json({});
  };
  const relay = (request, extra = {}) => relayProvider(request, { ...grant, fetch, ...extra });
  await Promise.all(cases.map((request) => assert.rejects(relay(request), denied)));
  for (const server of [
    "vaultwarden",
    "https://vaultwarden.example.test/",
    "https://vaultwarden.example.test/path",
    "http://127.0.0.1",
  ])
    await assert.rejects(relay(password, { server }), denied);
  await assert.rejects(relay(password, { email: "other@example.test" }), denied);
  for (const change of [
    { iss: "https://identity.bitwarden.com" },
    { aud: "other" },
    { scope: undefined },
    { scope: ["offline_access"] },
    { client_id: "browser" },
    { sub: crypto.randomUUID() },
    { exp: 1 },
    { email: "other@example.test" },
  ]) {
    await assert.rejects(
      relay({ op: "sync" }, { accessToken: syntheticJwt({ ...claims, ...change }) }),
      denied,
    );
  }
  for (const accessToken of [undefined, "opaque"])
    await assert.rejects(relay({ op: "sync" }, { accessToken }), denied);
  assert.equal(attempts, 0);
});

test("The relay reaches only the chosen Vaultwarden server and binds that server's tokens", async () => {
  const vaultwardenOrigin = "https://vaultwarden.example.test";
  const urls = [];
  const relay = (request, accessToken) =>
    relayProvider(request, {
      ...grant,
      accessToken,
      server: vaultwardenOrigin,
      async fetch(url) {
        urls.push(url);
        return Response.json(rawFixture("v1").sync);
      },
    });
  const issued = {
    iss: vaultwardenOrigin + "|login",
    client_id: "web",
    device: crypto.randomUUID(),
  };
  const read = (change) => relay({ op: "sync" }, syntheticJwt({ ...issued, ...change }));
  for (const change of [
    { iss: identity },
    { iss: vaultwardenOrigin },
    { iss: "https://other.example.test|login" },
    { aud: "api" },
    { scope: ["api"] },
    { client_id: "browser" },
    { sub: crypto.randomUUID() },
    { email: "other@example.test" },
  ])
    await assert.rejects(read(change), denied);
  assert.deepEqual(urls, []);
  await read();
  assert.deepEqual(urls, [vaultwardenOrigin + "/api/sync"]);
});

test("The relay rejects redirects, oversized responses, cancellations and private errors", async () => {
  const input = { op: "prelogin", email: v1Email };
  const make = async (response) => {
    const calls = [];
    const fetch = async (url, init) => {
      calls.push(url === identity + "/accounts/prelogin/password" && init.redirect === "manual");
      return response();
    };
    await assert.rejects(relayProvider(input, { ...grant, fetch }), denied);
    assert.deepEqual(calls, [true]);
  };
  await make(() => Response.redirect(owner));
  await make(() =>
    Response.json({ kdf: 0, kdfIterations: 100_000, padding: "x".repeat(256 * 1024) }),
  );
  await make(() => {
    throw new Error("private detail");
  });
  const controller = new AbortController();
  controller.abort(new Error("private detail"));
  let fetched = false;
  await assert.rejects(
    relayProvider(input, {
      ...grant,
      signal: controller.signal,
      fetch: async () => {
        fetched = true;
      },
    }),
    denied,
  );
  assert.equal(fetched, false);
});

test("An isolated HTTPS page enrolls through the relayed steps with only synthetic cloud replies", async (t) => {
  const store = new AccountStore(database(t), randomBytes(32).toString("base64url"));
  const ticket = newTicket(grant.server);
  await store.begin(store.status().id, ticket);
  const prelogin = {
    kdfSettings: { kdfType: 1, iterations: 6, memory: 32, parallelism: 4 },
    salt: "Synthetic",
  };
  const expected = requireOk(
    await derivePasswordAuthentication(
      {
        connectionId: grant.connectionId,
        email: v1Email,
        password: v1Password,
        prelogin: { mode: "password", response: prelogin },
      },
      nodeSdk,
    ),
  );
  const raw = rawFixture("v2");
  const upstream = [];
  const events = [];
  let device;
  const provider = async (url, init) => {
    const req = new Request(url, init);
    try {
      const body = await req.text();
      const { headers } = req;
      assert.ok(!body.includes(v1Password) && !headers.has("Cookie"));
      assert.ok(
        headers.get("Bitwarden-Client-Version") === "2026.10.1" &&
          headers.get("Device-Type") === "9",
      );
      if (req.url === api + "/sync") {
        upstream.push("sync");
        assert.ok(
          req.method === "GET" &&
            !body &&
            headers.get("Authorization") === "Bearer " + raw.token.access_token,
        );
        return Response.json(raw.sync);
      }
      assert.ok(req.method === "POST" && !headers.has("Authorization"));
      if (req.url === identity + "/accounts/prelogin/password") {
        upstream.push("prelogin");
        assert.ok(isDeepStrictEqual(JSON.parse(body), { email: v1Email }));
        return Response.json(prelogin);
      }
      if (req.url === api + "/two-factor/send-email-login") {
        upstream.push("send-email");
        const email = JSON.parse(body);
        assert.ok(
          email.masterPasswordHash === expected.masterPasswordHash &&
            email.deviceIdentifier === device,
        );
        return new Response(null, { status: 200 });
      }
      assert.ok(req.url === identity + "/connect/token");
      upstream.push("password");
      const form = new URLSearchParams(body);
      assert.ok(form.get("deviceType") === "9" && form.get("client_id") === "web");
      assert.ok(
        form.get("grant_type") === "password" &&
          form.get("password") === expected.masterPasswordHash,
      );
      if (!device) {
        device = form.get("deviceIdentifier");
        return Response.json(
          {
            error: "invalid_grant",
            TwoFactorProviders: [1, 7],
            TwoFactorProviders2: { 1: null, 7: null },
          },
          { status: 400 },
        );
      }
      assert.ok(device === form.get("deviceIdentifier") && form.get("twoFactorProvider") === "1");
      assert.ok(form.get("twoFactorToken") === "123456" && form.get("twoFactorRemember") === "0");
      raw.token.access_token = syntheticJwt({ ...claims, device });
      return Response.json(raw.token);
    } catch {
      events.push("unexpected provider request");
      return new Response(null, { status: 403 });
    }
  };
  const deps = { store, fetch: provider, openSnapshot };
  const answered = [];
  let browser;
  try {
    browser = await chromium.launch({
      channel: "chromium",
      args: ["--host-resolver-rules=MAP * ~NOTFOUND"],
    });
    const context = await browser.newContext({ serviceWorkers: "block", offline: true });
    const operations = [];
    await context.route("**/*", async (route) => {
      try {
        const req = route.request();
        const url = new URL(req.url());
        assert.ok(url.origin === owner && !url.search);
        if (req.method() === "GET" && assets.has(url.pathname)) {
          const [contentType, body] = assets.get(url.pathname);
          return await route.fulfill({
            body,
            contentType,
            headers: { "Content-Security-Policy": policy },
          });
        }
        assert.ok(url.pathname === "/relay" && req.method() === "POST");
        const body = req.postData();
        assert.ok(!body.includes(v1Password));
        const request = JSON.parse(body);
        const index = operations.push(request.op) - 1;
        const reply = await relay(deps, ticket.id, index, request);
        answered.push(JSON.stringify(reply));
        return await route.fulfill({ json: reply });
      } catch {
        events.push("unexpected browser request");
        return route.abort();
      }
    });
    const tab = await context.newPage();
    tab.on("console", () => events.push("console"));
    tab.on("pageerror", () => events.push("pageerror"));
    await tab.goto(owner);
    await tab.waitForFunction(() => typeof globalThis.providerProbe === "function", undefined, {
      timeout: 10_000,
    });
    const probe = (host) =>
      tab.evaluate(
        (args) => globalThis.providerProbe(...args),
        [
          { ...grant, password: v1Password },
          [{ sendEmail: true }, { provider: 1, code: "123456" }],
          null,
          host,
        ],
      );
    assert.ok((await probe(false)).rejected);
    assert.deepEqual(operations, []);
    const { result, challenges } = await probe(true);
    assert.deepEqual(events, []);
    assert.deepEqual(operations, ["prelogin", "password", "send-email", "password", "sync"]);
    assert.deepEqual(upstream, operations);
    assert.ok(
      isDeepStrictEqual(challenges, Array(2).fill({ kind: "mfa-required", providers: [1] })),
    );
    // No token of the provider reaches the page.
    for (const secret of [raw.token.access_token, raw.token.refresh_token])
      assert.ok(answered.every((reply) => !reply.includes(secret)));
    assert.deepEqual(Object.keys(result).sort(), ["digest", "securityVersion", "userKey"]);
    await compare("v2", async (local) => {
      assert.ok(result.userKey === local.enrollment.userKey);
      assert.equal(await finish(deps, ticket.id, result), true);
    });
    const { session } = (await store.load()).value;
    assert.ok(session.deviceIdentifier === device);
    assert.ok(isDeepStrictEqual(admitProviderSession(session), session));
  } finally {
    await browser?.close();
  }
});
