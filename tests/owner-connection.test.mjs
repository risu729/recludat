import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import { chromium } from "playwright";
import { Miniflare, Log, LogLevel } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { accountUserId, syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { v1Email, v1Password } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { output, text, service, fixture } from "./runtime.mjs";
import { mcpFixture } from "./vaultwarden-mcp.mjs";
import { email as serverEmail, seed, start } from "./vaultwarden.mjs";
import { vaultwardenOrigin } from "./enrollment-provider-vaultwarden.mjs";
import { rawFixture } from "./fixtures.mjs";
import { guest } from "./guest.mjs";
import { assertClean, recorder, settled, textsOf } from "./logs.mjs";
import { passkeyRecord } from "./records.mjs";
import { compare } from "./setup.mjs";
import { checkAssertion, request as options } from "./webauthn.mjs";
import {
  callers,
  collectors,
  issue as caller,
  keysAddress,
  lustret,
  mcp as mcpWorker,
  network,
  recludat as recludatWorker,
  relay,
  signer,
  signingKeys,
  tester as testerOf,
} from "./signer.mjs";
import { owner } from "../workers/mcp/enroll.mjs";
import { serve } from "../workers/mcp/server.mjs";

const host = "owner.example.test";
const origin = "https://" + host;
const conf = {
  MCP_HOST: host,
  ACCESS_ISSUER: "https://example-test.cloudflareaccess.com",
  ACCESS_AUDIENCE: "tools-app",
  ENROLL_AUDIENCE: "setup-app",
  OWNER_SUBJECT: "owner",
};
const { privateKey, publicKey } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), kid: "fixture" };
async function issue(aud, extra = {}) {
  return await new SignJWT({
    type: "app",
    sub: conf.OWNER_SUBJECT,
    aud,
    iss: conf.ACCESS_ISSUER,
    ...extra,
  })
    .setProtectedHeader({ alg: "RS256", kid: jwk.kid })
    .setIssuedAt()
    .setExpirationTime("10m")
    .sign(privateKey);
}
const jwt = await issue([conf.ENROLL_AUDIENCE]);
const tools = await issue([conf.ACCESS_AUDIENCE]);
const apiHeaders = {
  "content-type": "application/json",
  "x-recludat-owner": "v1",
  "sec-fetch-site": "same-origin",
  origin,
  "cf-access-jwt-assertion": jwt,
};
const endpoint = origin + "/enroll/api";
// A private entrypoint of the owner page. It counts what the page released.
const released = [];
const entrypoint = (operations, { refused = false } = {}) => ({
  open(value) {
    assert.equal(value, "synthetic");
    // Like a pending remote call, it has the methods of its result.
    const pending = refused ? Promise.reject(new Error("refused")) : Promise.resolve();
    return Object.assign(pending, operations, {
      [Symbol.dispose]: () => released.push(operations),
    });
  },
});
const ownToken = { getToken: async () => "synthetic" };
const ownerBindings = (sync, vault) => ({
  OWNER_SYNC: entrypoint(sync),
  OWNER_VAULT: entrypoint(vault),
  ENROLL_SYNC_TOKEN: ownToken,
  ENROLL_VAULT_TOKEN: ownToken,
});
test("The owner state names the connected account and survives an unreadable one", async () => {
  const id = crypto.randomUUID();
  const phase = (name) => ({ status: async () => ({ phase: name, id }) });
  const account = { email: v1Email, server: "cloud-us" };
  for (const [name, answer, expected] of [
    ["active", async () => account, account],
    ["active", async () => null, null],
    ["active", async () => ({ ...account, userId: accountUserId }), null],
    ["active", async () => ({ ...account, email: "" }), null],
    ["active", async () => ({ ...account, server: "http://vault.example.test" }), null],
    ["active", undefined, null],
    ["empty", async () => account, null],
    ["incomplete", async () => account, null],
  ]) {
    const request = new Request(endpoint, {
      method: "POST",
      body: '{"op":"state"}',
      headers: apiHeaders,
    });
    const bindings = ownerBindings({ ...phase(name), account: answer }, phase(name));
    released.length = 0;
    const response = await owner(request, { ...conf, ...bindings }, () => async () => publicKey);
    assert.equal(response.status, 200);
    const { revision, ...shown } = await response.json();
    assert.match(revision, /^[0-9a-f]{64}$/u);
    assert.deepEqual(shown, { state: name, account: expected });
    assert.equal(released.length, 2);
  }
});
test("An enrollment that starts in one store only is cleared in both", async () => {
  const key = { kty: "EC", crv: "P-256", x: "a", y: "b" };
  for (const broken of ["sync", "vault"]) {
    const events = [];
    const store = (name) => ({
      status: async () => ({ phase: "empty", id: "90000000-0000-4000-8000-000000000001" }),
      async begin() {
        if (name === broken) throw new Error("unavailable");
        // The other store fails first.
        await new Promise((resolve) => setTimeout(resolve, 20));
        events.push("begin " + name);
        return key;
      },
      async revoke() {
        events.push("revoke " + name);
        return true;
      },
    });
    const bindings = ownerBindings(store("sync"), store("vault"));
    const send = (message) =>
      owner(
        new Request(endpoint, {
          method: "POST",
          body: JSON.stringify(message),
          headers: apiHeaders,
        }),
        { ...conf, ...bindings },
        () => async () => publicKey,
      );
    const { revision } = await (await send({ op: "state" })).json();
    const response = await send({ op: "start", revision, server: "cloud-eu" });
    assert.equal(response.status, 409);
    const other = broken === "sync" ? "vault" : "sync";
    assert.deepEqual(events, ["begin " + other, "revoke sync", "revoke vault"]);
  }
});
test("Neither store changes if one of them does not open", async () => {
  for (const refused of ["OWNER_SYNC", "OWNER_VAULT"]) {
    const ran = [];
    const store = { clearVersions: () => ran.push("sync"), clearReceipts: () => ran.push("vault") };
    const bindings = ownerBindings(store, store);
    bindings[refused] = entrypoint(store, { refused: true });
    const request = new Request(endpoint, {
      method: "POST",
      body: '{"op":"clear-saved"}',
      headers: apiHeaders,
    });
    const response = await owner(request, { ...conf, ...bindings }, () => async () => publicKey);
    assert.equal(response.status, 409);
    assert.deepEqual(ran, []);
  }
});
test("Owner assets and state changes require a separate owner audience and same-origin requests", async () => {
  const request = (path, token = jwt, overrides = {}) =>
    new Request(origin + path, {
      headers: { "cf-access-jwt-assertion": token },
      ...overrides,
    });
  const status = async (req, extra = {}) => {
    const response = await owner(req, { ...conf, ...extra }, () => async () => publicKey);
    assert.equal(response.headers.get("cache-control"), "private, no-store");
    assert.equal(response.headers.get("x-frame-options"), "DENY");
    assert.ok(!response.headers.has("access-control-allow-origin"));
    return response.status;
  };
  for (const path of [
    "/enroll",
    "/enroll/",
    "/enroll/style.css",
    "/enroll/provider-worker.mjs",
    "/enroll/index.mjs",
    "/enroll/provider.wasm",
    "/enroll/api",
  ]) {
    assert.equal(await status(request(path, tools)), 401);
    assert.equal(await status(request(path, "")), 401);
    assert.equal(await status(request(path), { ENROLL_AUDIENCE: conf.ACCESS_AUDIENCE }), 503);
    assert.equal(
      await status(request(path, await issue([conf.ACCESS_AUDIENCE, conf.ENROLL_AUDIENCE]))),
      401,
    );
    assert.equal(
      await status(request(path, await issue([conf.ENROLL_AUDIENCE], { sub: "different" }))),
      403,
    );
  }
  for (const path of [
    "/",
    "/enroll/index.html",
    "/enroll//",
    "/enroll?other",
    "/enroll/%69ndex.mjs",
    "/enroll%2Fapi",
    "/enroll/other",
    "/mcp",
  ]) {
    assert.equal(await status(request(path)), 404);
  }
  assert.equal(
    (
      await serve(
        request("/mcp", jwt),
        { ...conf, ACCESS_AUDIENCE: conf.ENROLL_AUDIENCE },
        () => async () => publicKey,
      )
    ).status,
    503,
  );
  const change = (headers, body = "{}") =>
    new Request(endpoint, { method: "POST", body, headers: { ...apiHeaders, ...headers } });
  for (const headers of [
    { origin: "null" },
    { origin: "https://other.example.test" },
    { "sec-fetch-site": "same-site" },
    { "sec-fetch-site": "cross-site" },
    { "x-recludat-owner": "" },
    { "content-type": "text/plain" },
    { "content-encoding": "gzip" },
  ]) {
    assert.equal(await status(change(headers)), 403);
  }
  assert.equal(await status(request("/enroll/api")), 405);
  for (const body of [
    "",
    "x".repeat(410000),
    '{"op":"download"}',
    '{"op":"state","role":"other"}',
  ]) {
    assert.equal(await status(change({}, body)), 409);
  }
});
function protectedKey() {
  return text(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"));
}

const identity = "https://identity.bitwarden.eu";
const api = "https://api.bitwarden.eu";
// Pass each request of Sync to the offline Vaultwarden container.
function forward(request, ops) {
  const known = [
    { op: "prelogin", target: "POST /identity/accounts/prelogin/password" },
    { op: "password", target: "POST /identity/connect/token" },
    { op: "sync", target: "GET /api/sync" },
    { op: "read", target: "GET /api/ciphers/ID" },
    { op: "create", target: "POST /api/ciphers" },
    { op: "update", target: "PUT /api/ciphers/ID" },
    { op: "trash", target: "PUT /api/ciphers/ID/delete" },
  ];
  return async (req) => {
    const { origin: server, pathname, search } = new URL(req.url);
    const route = req.method + " " + pathname.replace(/[0-9a-f]{8}(?:-[0-9a-f]{4,12}){4}/u, "ID");
    const { op } = known.find(({ target }) => target === route);
    const body = await req.text();
    if (server === "https://other.example.test") {
      ops.push(op + " elsewhere");
      assert.deepEqual(JSON.parse(body), { email: serverEmail });
      return new Response("<!doctype html>", { headers: { "Content-Type": "text/html" } });
    }
    assert.ok(server === vaultwardenOrigin && !search);
    assert.ok(!body.includes(v1Password));
    assert.ok(req.headers.get("device-type") === "9" && !req.headers.get("cookie"));
    ops.push(op);
    const reply = request(pathname, { method: req.method, headers: req.headers, body });
    return new Response(reply.body, reply);
  };
}

function cloud(base, { records, forwarding, vaultwarden, claims }) {
  const ops = [];
  const events = [];
  // What the provider and the stores are given.
  const secrets = [];
  const raw = rawFixture(records ? "uri-totp" : "v2");
  let device;
  let changed = false;
  const passOn = vaultwarden && forward(vaultwarden, ops);
  const provider = async (req) => {
    if (req.url === keysAddress) return signingKeys(req);
    try {
      if (passOn) return await passOn(req);
      const body = await req.text();
      assert.ok(!body.includes(v1Password));
      assert.ok(req.headers.get("device-type") === "9" && !req.headers.get("cookie"));
      if (req.url === identity + "/accounts/prelogin/password") {
        ops.push("prelogin");
        if (records) return Response.json({ kdf: 0, kdfIterations: 100_000 });
        return Response.json({
          kdfSettings: { kdfType: 1, iterations: 6, memory: 32, parallelism: 4 },
          salt: "Synthetic",
        });
      }
      if (req.url === identity + "/connect/token") {
        ops.push("password");
        const form = new URLSearchParams(body);
        secrets.push(form.get("password"));
        assert.ok(form.get("grant_type") === "password" && form.get("client_id") === "web");
        // Each attempt is a new device and needs its own code.
        if (!form.has("twoFactorToken")) {
          device = form.get("deviceIdentifier");
          return Response.json(
            { error: "invalid_grant", TwoFactorProviders: [0], TwoFactorProviders2: { 0: null } },
            { status: 400 },
          );
        }
        assert.ok(
          device === form.get("deviceIdentifier") && form.get("twoFactorToken") === "123456",
        );
        raw.token.access_token = syntheticJwt({ iss: identity, client_id: "web", device });
        return Response.json(raw.token);
      }
      assert.ok(req.headers.get("authorization") === "Bearer " + raw.token.access_token);
      if (forwarding && req.url !== api + "/sync") {
        assert.ok(req.url.startsWith(api + "/"));
        const path = req.url.slice(api.length);
        const label = path
          .replace(/^\/ciphers\/[0-9a-f-]{36}/u, "item")
          .replace(/^\/folders\/[0-9a-f-]{36}/u, "folder");
        ops.push(req.method + " " + label);
        const result = forwarding.send(req.method, path, body, accountUserId);
        if (req.method === "GET") return Response.json(result);
        return new Response(null, { status: forwarding.lose ? 502 : 200 });
      }
      assert.ok(req.url === api + "/sync" && req.method === "GET");
      ops.push("sync");
      const value = structuredClone(raw.sync);
      if (records) {
        // Only the encrypted records cross from the local server. The identity,
        // device challenge, session, profile and transport remain simulated.
        const { ciphers, folders } = records();
        value.ciphers = ciphers;
        value.folders = folders;
      }
      if (changed === "archive") value.ciphers[0].archivedDate = "2025-01-01T00:00:00.000Z";
      if (changed === "empty") value.ciphers = [];
      if (changed === "tamper") value.ciphers[0].data = "a";
      if (changed === "offline") return new Response(null, { status: 503 });
      return Response.json(value);
    } catch {
      events.push("unexpected provider request");
      return new Response(null, { status: 400 });
    }
  };
  const runtime = (handler) => ({ outboundService: { type: "fetcher", handler } });
  const keys = [protectedKey().value, protectedKey().value];
  secrets.push(...keys, raw.token.refresh_token);
  const recludat = [
    output(
      "mcp",
      {
        ...Object.fromEntries(
          Object.entries({ ...conf, MCP_HOST: new URL(base).host }).map(([key, v]) => [
            key,
            text(v),
          ]),
        ),
        ...callers.mcp,
      },
      "recludat-mcp",
      runtime((req) => {
        assert.ok(req.url === conf.ACCESS_ISSUER + "/cdn-cgi/access/certs");
        return Response.json({ keys: [jwk] });
      }),
    ),
    output(
      "vault",
      { PROTECTION_KEY: text(keys[0]), ...callers.vault },
      "recludat-vault",
      network(),
    ),
    output(
      "sync",
      { PROTECTION_KEY: text(keys[1]), ...callers.sync },
      "recludat-sync",
      runtime(provider),
    ),
  ];
  const logs = recorder(...recludat);
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    unsafeInspectDurableObjects: true,
    workers: [
      ...recludat,
      logs.worker,
      signer(claims),
      fixture("tester", relay, {
        GUEST: service("recludat-sync", "Enrollment"),
        OWNER: {
          ...service("recludat-sync", "Enrollment"),
          props: { consumer: "recludat-owner", scope: "enroll-v1" },
        },
        SNOOP: service("recludat-vault", "Enrollment"),
        SOURCE: service("recludat-sync", "Refresh"),
        WRITER: {
          ...service("recludat-vault", "Changes"),
          props: { consumer: "recludat-mcp", scope: "write-v1" },
        },
        WRITER_NO_PROPS: service("recludat-vault", "Changes"),
        BROWSER: {
          ...service("recludat-vault", "Browser"),
          props: { consumer: "lustret-runtime", scope: "browser-v1" },
        },
        EXPORT: {
          ...service("recludat-vault", "Export"),
          props: { consumer: "recludat", scope: "export-v1" },
        },
        LOGIN: {
          ...service("recludat-vault", "KoganeLogin"),
          props: { consumer: "kogane", url: "https://synthetic.example.test/login" },
        },
        WRITER_READ_ONLY: {
          ...service("recludat-vault", "Changes"),
          props: { consumer: "recludat-mcp", scope: "read-v1" },
        },
      }),
    ],
  });
  const client = new Client(
    { name: "fixture", version: "1.0.0" },
    { versionNegotiation: { mode: { pin: "2026-07-28" } } },
  );
  const connect = () =>
    client.connect(
      new StreamableHTTPClientTransport(new URL("/mcp", base), {
        fetch: async (input, options) => {
          const req = new Request(input, options);
          const headers = new Headers(req.headers);
          headers.set("cf-access-jwt-assertion", tools);
          return mf.dispatchFetch(req.url, {
            method: req.method,
            headers,
            ...(req.body ? { body: await req.text() } : {}),
          });
        },
      }),
    );
  return {
    mf,
    logs: logs.events,
    secrets,
    events,
    ops,
    client,
    connect,
    change(next) {
      changed = next;
    },
  };
}

async function withOwner(check, { changed = false, ...upstream } = {}) {
  const { records, vaultwarden } = upstream;
  // Real HTTPS exercises browser-generated Origin and Fetch Metadata.
  // The one-use test certificate never touches disk or the system trust store.
  const pem = execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-noenc",
      "-subj",
      "/CN=" + host,
      "-addext",
      "subjectAltName=DNS:" + host,
      "-days",
      "1",
      "-keyout",
      "-",
      "-out",
      "-",
    ],
    { stdio: ["ignore", "pipe", "ignore"] },
  );
  const cert = pem.subarray(pem.indexOf("-----BEGIN CERTIFICATE-----"));
  const pin = createHash("sha256")
    .update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const listener = createServer({ key: pem, cert });
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const base = origin + ":" + listener.address().port;
  const { mf, logs, secrets, events, ops, client, connect, change } = cloud(base, upstream);
  const email = vaultwarden ? serverEmail : v1Email;
  const history = [];
  let saved;
  let loseFinish = false;
  const submit = (message) =>
    mf.dispatchFetch(base + "/enroll/api", {
      method: "POST",
      headers: { ...apiHeaders, origin: base },
      body: JSON.stringify(message),
    });
  // What the tools were given and returned. No log can hold any of it.
  const told = [];
  const callTool = client.callTool.bind(client);
  client.callTool = async (request) => {
    told.push(request.arguments);
    const answer = await callTool(request);
    if (!answer.isError) told.push(answer.content[0].text);
    return answer;
  };
  const search = (args = {}) => client.callTool({ name: "search_items", arguments: args });
  let browser;
  listener.on("request", async (req, reply) => {
    try {
      if (req.url === "/favicon.ico") return reply.writeHead(404).end();
      const url = new URL(req.url, base);
      assert.ok(
        url.origin === base &&
          req.headers.host === url.host &&
          !url.search &&
          url.pathname.startsWith("/enroll"),
      );
      const headers = new Headers(req.headers);
      headers.set("cf-access-jwt-assertion", jwt);
      const init = { method: req.method, headers };
      let action;
      if (req.method === "POST") {
        assert.ok(url.pathname === "/enroll/api");
        assert.ok(
          headers.get("origin") === base && headers.get("sec-fetch-site") === "same-origin",
        );
        let raw = "";
        for await (const chunk of req) raw += chunk;
        assert.ok(!raw.includes(v1Password) && !raw.includes(email));
        assert.ok(!/masterPasswordHash|deviceIdentifier|accessToken|userKey|twoFactor/u.test(raw));
        const message = JSON.parse(raw);
        action = message.op;
        if (action === "finish") {
          saved = message;
          if (loseFinish) {
            loseFinish = false;
            history.push([action, 409]);
            return reply.writeHead(409).end();
          }
        }
        init.body = raw;
      }
      const res = await mf.dispatchFetch(url.href, init);
      // The page counts the saved history after it has shown the state.
      if (action === "saved") assert.equal(res.status, 200);
      else if (action) history.push([action, res.status]);
      reply
        .writeHead(res.status, Object.fromEntries(res.headers))
        .end(Buffer.from(await res.arrayBuffer()));
    } catch {
      events.push("unexpected browser request");
      reply.writeHead(500).end();
    }
  });
  try {
    const tester = await mf.getBindings("tester");
    const call = await testerOf(mf);
    for (const target of ["GUEST", "SNOOP", "SOURCE", "OWNER"])
      assert.deepEqual(await call({ target }), { refused: true });
    // This one forwards the call, and the object refuses it.
    const unsigned = { target: "WRITER", method: "change", args: [{}] };
    assert.deepEqual(await call(unsigned), { failed: true });
    const asOwner = async (method, ...args) => {
      const token = await caller("recludat-sync/enroll-v1", mcpWorker);
      return await call({ target: "OWNER", token, method, args });
    };
    assert.equal((await mf.dispatchFetch(base + "/enroll/provider.wasm")).status, 401);
    assert.equal((await mf.dispatchFetch(base + "/enroll/index.html")).status, 404);
    for (const [path, grant] of [
      ["/enroll", tools],
      ["/enroll/index.mjs", tools],
      ["/enroll/provider.wasm", tools],
      ["/enroll/api", tools],
      ["/mcp", jwt],
    ]) {
      const response = await mf.dispatchFetch(base + path, {
        method: path === "/mcp" || path.endsWith("/api") ? "POST" : "GET",
        headers: { "cf-access-jwt-assertion": grant },
      });
      assert.equal(response.status, 401);
    }
    await connect();
    assert.equal((await search()).isError, true);
    browser = await chromium.launch({
      channel: "chromium",
      args: [
        "--host-resolver-rules=MAP " + host + " 127.0.0.1, MAP * ~NOTFOUND",
        "--ignore-certificate-errors-spki-list=" + pin,
        "--no-proxy-server",
      ],
    });
    const context = await browser.newContext({ serviceWorkers: "block" });
    const page = await context.newPage();
    page.on("pageerror", () => events.push("script error"));
    page.setDefaultTimeout(10000);
    const checkUi = async (selector) => {
      try {
        await page.locator(selector).waitFor({ state: "visible" });
      } catch {
        // Never include page contents, form data or authentication responses.
        assert.fail(JSON.stringify({ selector, history, ops, events }));
      }
    };
    await page.goto(base + "/enroll");
    await checkUi("#setup");
    const ownerState = async () => await (await submit({ op: "state" })).json();
    const { revision: seen, ...before } = await ownerState();
    assert.deepEqual(before, { state: "empty", account: null });
    // Only the exact origin of a server is accepted, even past the page.
    const { id: unused } = (await asOwner("status")).answer;
    for (const server of [
      "http://vaultwarden.example.test",
      vaultwardenOrigin + "/",
      vaultwardenOrigin + "/path",
    ]) {
      assert.equal((await submit({ op: "start", revision: seen, server })).status, 409);
      // Sync refuses it as well, without the check in MCP.
      const ticket = { id: crypto.randomUUID(), expiresAt: Date.now() + 60_000, server };
      assert.deepEqual(await asOwner("begin", unused, ticket), { failed: true });
    }
    const fillIn = async () => {
      await page.fill("#email", email);
      await page.fill("#password", v1Password);
      await page.check("#consent");
      await page.click("#enroll");
    };
    if (vaultwarden) {
      await page.selectOption("#server", "vaultwarden");
      // A mistyped address gets the email only. The page then starts over
      // without a revocation and keeps the address for a correction.
      await page.fill("#address", "https://other.example.test");
      await fillIn();
      await checkUi("#error");
      await checkUi("#setup");
      assert.match(await page.innerText("#error"), /No usable answer from other\.example\.test/u);
      assert.equal(await page.inputValue("#address"), "https://other.example.test");
      assert.deepEqual(ops, ["prelogin elsewhere"]);
      assert.deepEqual(history.splice(0), [
        ["state", 200],
        ["start", 200],
        ["relay", 409],
        ["revoke", 200],
        ["state", 200],
      ]);
      ops.length = 0;
      await page.fill("#address", vaultwardenOrigin + "/");
    } else {
      await page.selectOption("#server", "cloud-eu");
      if (!records) {
        // Canceling clears the attempt, so that a new one can start.
        await fillIn();
        await checkUi("#challenge");
        await page.click("#cancel");
        await checkUi("#setup");
        assert.match(await page.innerText("#error"), /Enrollment canceled/u);
        assert.deepEqual(history.splice(0).slice(-2), [
          ["revoke", 200],
          ["state", 200],
        ]);
        // From the last step on, only the owner can clear an attempt.
        loseFinish = true;
        await fillIn();
        await checkUi("#challenge");
        await page.fill("#code", "123456");
        await page.click("#verify");
        await checkUi("#connected");
        assert.match(await page.innerText("#error"), /could not confirm the result/u);
        assert.deepEqual(history.splice(0).slice(-2), [
          ["finish", 409],
          ["state", 200],
        ]);
        await page.click("#revoke");
        await page.click("#confirm");
        await page.click("#reconnect");
        await checkUi("#setup");
        ops.length = 0;
        history.length = 0;
      }
    }
    await fillIn();
    if (!vaultwarden) {
      await checkUi("#challenge");
      await page.fill("#code", "123456");
      await page.click("#verify");
    }
    await checkUi("#connected");
    assert.deepEqual(events, []);
    const signIn = vaultwarden
      ? ["prelogin", "password", "sync", "sync"]
      : ["prelogin", "password", "password", "sync", "sync"];
    assert.deepEqual(ops, signIn);
    assert.ok(history.every(([, status]) => status === 200));
    assert.ok(saved);
    assert.equal((await submit(saved)).status, 409);
    const { state, account } = await ownerState();
    const server = vaultwarden ? vaultwardenOrigin : "cloud-eu";
    assert.deepEqual([state, account], ["active", { email, server }]);
    // Read only structure/booleans from the synthetic SQLite rows. Evict
    // both isolates so the next read must reopen independent protected state.
    async function restart(empty = false) {
      for (const [serviceName, objectName, name] of [
        ["recludat-sync", "SyncState", "primary"],
        ["recludat-vault", "VaultState", "apac-ne"],
      ]) {
        const account = { name };
        const storage = await mf.unsafeGetDurableObjectStorage(serviceName, objectName, account);
        const rows = await storage.exec(
          "SELECT phase, length(protected) AS size, instr(protected, '{') AS plain FROM account",
        );
        assert.equal(rows.length, 1);
        assert.ok(rows[0].plain === 0);
        assert.ok(
          empty
            ? rows[0].phase === "empty" && rows[0].size === 0
            : rows[0].phase === "active" && rows[0].size > 0,
        );
        await mf.unsafeEvictDurableObject(serviceName, objectName, account);
      }
    }
    await restart();
    assert.deepEqual(ops, signIn);
    await check({ client, ops, search, change, tester, mf, told });
    await page.click("#revoke");
    await page.click("#confirm");
    await checkUi("#reconnect");
    await restart(true);
    const count = ops.length;
    assert.equal((await submit(saved)).status, 409);
    assert.equal((await search()).isError, true);
    assert.equal(ops.length, count);
    // The history outlives the connection until the owner deletes it.
    const kept = async (op) => await (await submit({ op })).json();
    const { versions, changes } = await kept("saved");
    assert.deepEqual([versions > 0, changes > 0], [changed, changed]);
    // The Worker that replaces these gets all of it, also without a connection.
    const taken = async (method, ...args) => {
      const token = await caller("recludat-vault/export-v1", recludatWorker);
      return (await call({ target: "EXPORT", token, method, args })).answer;
    };
    assert.deepEqual(await taken("counts"), { versions, changes });
    const moved = {
      versions: await taken("versions", null),
      changes: await taken("changes", null),
    };
    assert.deepEqual([moved.versions.length, moved.changes.length], [versions, changes]);
    for (const { itemId, savedAt, record, note } of moved.versions)
      assert.ok(JSON.parse(record).id === itemId && savedAt > 0 && note.written.length > 0);
    assert.ok(moved.changes.every(({ value }) => value.operation && value.status));
    const last = moved.versions.at(-1)?.id ?? moved.changes.at(-1)?.id ?? crypto.randomUUID();
    assert.deepEqual(await taken("versions", last), []);
    assert.deepEqual(await kept("clear-saved"), { ok: true });
    assert.deepEqual(await kept("saved"), { versions: 0, changes: 0 });
    assert.deepEqual(events, []);
    await settled(logs);
    const lines = assertClean(logs, [
      email,
      v1Password,
      "123456",
      jwt,
      tools,
      ...secrets,
      ...textsOf(told),
    ]);
    // Each Worker wrote its own lines.
    for (const message of ["owner request", "read", "provider read"])
      assert.ok(lines.some((line) => line.message === message));
  } finally {
    listener.closeAllConnections();
    listener.close();
    await browser?.close();
    await client.close();
    await mf.dispose();
  }
}

test("The packaged web page connects both protected stores, reads a fresh synthetic account, and revokes", () =>
  withOwner(async ({ client, search, change }) => {
    const result = await search();
    assert.ok(!result.isError);
    const data = JSON.parse(result.content[0].text);
    assert.ok(data.items.length > 0);
    const itemAt = (snapshot) =>
      client.callTool({ name: "get_item", arguments: { id: data.items[0].id, snapshot } });
    assert.ok(!(await itemAt(data.snapshot)).isError);
    const folders = await client.callTool({
      name: "list_folders",
      arguments: { snapshot: data.snapshot },
    });
    assert.ok(!folders.isError);
    // Vaultwarden can change membership without changing the item revision.
    // All subsequent reads must observe that change, even the first pinned one.
    change("archive");
    assert.equal((await itemAt(data.snapshot)).isError, true);
    const active = JSON.parse((await search()).content[0].text);
    assert.equal(active.items.length, 0);
    assert.ok(active.snapshot !== data.snapshot);
    const archived = JSON.parse(
      (await search({ state: "archived", snapshot: active.snapshot })).content[0].text,
    );
    assert.ok(isDeepStrictEqual(archived.items, [{ ...data.items[0], state: "archived" }]));
    const detail = await itemAt(archived.snapshot);
    assert.ok(!detail.isError && JSON.parse(detail.content[0].text).item.archived === true);
    change(false);
    assert.equal((await itemAt(data.snapshot)).isError, true);
    const restored = JSON.parse((await search()).content[0].text);
    assert.ok(isDeepStrictEqual(restored.items, data.items));
    assert.ok(restored.snapshot !== data.snapshot && restored.snapshot !== active.snapshot);
    assert.ok(!(await itemAt(restored.snapshot)).isError);
    change("empty");
    const gone = JSON.parse((await search()).content[0].text);
    assert.ok(gone.items.length === 0 && gone.snapshot !== data.snapshot);
    assert.equal(
      (await client.callTool({ name: "list_folders", arguments: { snapshot: data.snapshot } }))
        .isError,
      true,
    );
    change(false);
    const again = JSON.parse((await search()).content[0].text);
    assert.ok(
      again.items.length === data.items.length &&
        again.snapshot !== data.snapshot &&
        again.snapshot !== gone.snapshot,
    );
    change("offline");
    assert.equal((await search()).isError, true);
    change("tamper");
    assert.equal((await search()).isError, true);
    change(false);
    assert.ok(!(await search()).isError);
  }));

test("Only the binding with the write scope can change the vault", () => {
  let unknown = false;
  const claims = {
    "recludat-sync/source-v1": () => (unknown ? { sub: "worker:" + "d".repeat(32) } : {}),
  };
  const check = async ({ search, mf, ops }) => {
    const { items, snapshot } = JSON.parse((await search()).content[0].text);
    const request = { op: "archive", snapshot, args: { id: items[0].id } };
    const count = ops.length;
    const call = await testerOf(mf);
    const token = await caller("recludat-vault/write-v1", mcpWorker);
    const change = (target, message) => call({ target, token, method: "change", args: [message] });
    for (const name of ["WRITER_NO_PROPS", "WRITER_READ_ONLY"])
      assert.deepEqual(await change(name, request), { refused: true });
    // Without Sync nothing can be read or sent.
    unknown = true;
    const { answer: stopped } = await change("WRITER", request);
    assert.deepEqual([stopped.status, stopped.reason], ["refused", "unavailable"]);
    assert.equal((await search()).isError, true);
    unknown = false;
    assert.equal(ops.length, count);
    const missing = { ...request, args: { id: crypto.randomUUID() } };
    const { answer: reply } = await change("WRITER", missing);
    assert.deepEqual([reply.status, reply.reason], ["refused", "not-found"]);
    assert.deepEqual(ops.slice(count), ["sync"]);
  };
  return withOwner(check, { claims });
});

test("A listed Worker gets the login released to it through the packaged Workers", async () => {
  const [worker, another] = collectors;
  const [username, password] = ["Synthetic name", "Synthetic secret"];
  const mark = worker + "+username+password+totp," + another + "+passkey";
  let record;
  await compare("uri-passkey", async ({ enrollment }) => {
    record = passkeyRecord(enrollment, { username, password, mark });
  });
  const records = () => {
    const { sync } = rawFixture("uri-passkey");
    Object.assign(sync.ciphers[0], record);
    return sync;
  };
  const check = async ({ search, change, mf, ops, told }) => {
    const call = await testerOf(mf);
    const ask = async (id, method = "login", ...args) => {
      const token = await caller("recludat-vault/kogane-login-v1", id);
      const { answer } = await call({ target: "LOGIN", token, method, args });
      told.push(structuredClone(answer));
      const totp = answer.logins?.[0].totp;
      if (totp) {
        assert.match(totp.value, /^\d{6,8}$/u);
        assert.ok(Math.abs(totp.validUntilMs - Date.now()) < 120_000);
        delete answer.logins[0].totp;
      }
      return answer;
    };
    const count = ops.length;
    assert.deepEqual(await ask(mcpWorker), { status: "refused" });
    assert.equal(ops.length, count);
    const found = { status: "ok", logins: [{ username, password, fields: {} }] };
    assert.deepEqual(await ask(worker), found);
    assert.deepEqual(ops.slice(count), ["sync"]);
    assert.deepEqual(await ask(worker, "assertion", options), { status: "none" });
    // The same item releases only its passkey to the other Worker.
    assert.deepEqual(await ask(another), { status: "none" });
    const { status, assertion } = await ask(another, "assertion", options);
    assert.equal(status, "ok");
    checkAssertion(assertion, assertion);
    // Reads of the account wait for each other.
    const [again, listed] = await Promise.all([ask(worker), search()]);
    assert.ok(again.status === "ok" && !listed.isError);
    change("offline");
    assert.deepEqual(await ask(worker), { status: "unavailable" });
    change("archive");
    assert.deepEqual(await ask(worker), { status: "none" });
    change(false);
    assert.deepEqual(await ask(worker), found);
  };
  await withOwner(check, { records });
});

test("Lustret's Worker reads the catalog and a value through the packaged Workers", () => {
  const records = () => rawFixture("uri-totp").sync;
  const check = async ({ change, mf, ops, told }) => {
    const call = await testerOf(mf);
    const ask = async (method, ...args) => {
      const token = await caller("recludat-vault/browser-v1", lustret);
      return (await call({ target: "BROWSER", token, method, args })).answer;
    };
    const { region, ...account } = await ask("session");
    assert.equal(region, "eu");
    const session = { launchId: crypto.randomUUID(), ...account };
    const host = {
      async request(...args) {
        const reply = await ask("request", ...args);
        if (!reply) throw new Error("unavailable");
        return reply;
      },
    };
    const { scan, selection } = guest(host, session);
    const count = ops.length;
    const { catalog, revision } = await scan();
    assert.ok(catalog.items.length > 0);
    const [{ id }] = catalog.items;
    const { value } = await selection(revision).field(catalog, id, "login.password", false);
    assert.ok(value.length > 0);
    told.push(catalog.items, value);
    assert.deepEqual(await scan(revision), { kind: "unchanged", revision });
    // For 5 seconds one provider read is enough.
    assert.deepEqual(ops.slice(count), ["sync"]);
    // A failure gives no reason, and an ended launch loses its scan.
    const other = { ...session, userId: crypto.randomUUID() };
    assert.equal(await ask("request", other, { op: "scan", previous: null }), null);
    const opened = await ask("request", session, { op: "scan", previous: null });
    await ask("end", session.launchId);
    assert.equal(await ask("request", session, { op: "finish", scan: opened.scan }), null);
    change("offline");
    await sleep(5000);
    await assert.rejects(scan(), { message: "unavailable" });
  };
  return withOwner(check, { records });
});

test("MCP observes edits in isolated Vaultwarden through the packaged Workers", async (t) => {
  const { check, upstream } = await mcpFixture(t);
  await withOwner(check, { ...upstream, changed: true });
});

for (const accountVersion of ["v1", "v2"]) {
  test(`The owner connects a ${accountVersion.toUpperCase()} account on a Vaultwarden server of the owner's choice`, async (t) => {
    const { send, request, stop } = start(vaultwardenOrigin);
    t.after(stop);
    const { token, input, created } = await seed(send, accountVersion);
    const { id } = created;
    await withOwner(
      async ({ client, ops, search }) => {
        const tool = async (name, args) => {
          const result = await client.callTool({ name, arguments: args });
          assert.ok(!result.isError);
          return JSON.parse(result.content[0].text);
        };
        const first = await tool("search_items", {});
        assert.deepEqual(
          first.items.map((item) => [item.id, item.hasTotp]),
          [[id, true]],
        );
        const { item } = await tool("get_item", { id, snapshot: first.snapshot, totp: true });
        assert.ok(/^[0-9]{6}$/u.test(item.totp.value));
        // An edit on the server shows on the next read.
        const edit = { ...input, favorite: true, lastKnownRevisionDate: created.revisionDate };
        send("/api/ciphers/" + id, edit, token.access_token, "PUT");
        assert.equal((await search({ snapshot: first.snapshot })).isError, true);
        assert.ok((await tool("search_items", {})).items[0].favorite);
        assert.ok(ops.slice(4).every((op) => op === "sync"));
        // Changes use the same server and the owner's own session.
        let { snapshot } = await tool("search_items", {});
        const change = async (name, args, ...sent) => {
          const count = ops.length;
          const result = await tool(name, { ...args, snapshot });
          assert.equal(result.status, "done", name + " " + result.reason);
          assert.deepEqual(ops.slice(count), ["sync", ...sent, "sync"]);
          ({ snapshot } = result);
          return result;
        };
        const visible = { id, name: "Region", value: "Example region" };
        await change("add_field", visible, "read", "update");
        const { item: extended } = await tool("get_item", { id, snapshot });
        assert.equal(extended.fields.at(-1).value, "Example region");
        // Replace a visible and a secret value, then bring both back.
        const fields = [{ field: "custom", name: "Region" }, { field: "password" }];
        const values = [
          { ...fields[0], value: "Next region" },
          { ...fields[1], generate: {} },
        ];
        await change("set_item_values", { id, values, overwrite: true }, "read", "update");
        const { versions } = await tool("list_item_history", { id, snapshot });
        assert.deepEqual(versions[0].written, [
          { ...fields[0], withheld: false, oldValue: "Example region" },
          { ...fields[1], withheld: true, hidden: extended.hidden.password },
        ]);
        const whole = await tool("get_item", { id, snapshot });
        assert.deepEqual(whole.history, { versions, more: false, nextBefore: null });
        assert.equal(whole.item.hidden.password.length, 20);
        const [{ version }] = versions;
        await change("restore_item_values", { id, version, fields }, "read", "update");
        const { item: back } = await tool("get_item", { id, snapshot });
        assert.deepEqual(back.fields, extended.fields);
        const add = ["https://accounts.example.test/"];
        await change("edit_item_uris", { id, add }, "read", "update");
        const { item: moved } = await tool("get_item", { id, snapshot });
        const added = add.map((uri) => ({ uri, match: null }));
        assert.deepEqual(moved.uris, [...extended.uris, ...added]);
        const made = await change("create_login", { name: "Example shop" }, "create");
        const { item: login } = await tool("get_item", { id: made.id, snapshot });
        assert.equal(login.name, "Example shop");
        await change("trash_item", { id: made.id }, "read", "trash");
      },
      { vaultwarden: request, changed: true },
    );
  });
}
