import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { Log, LogLevel, Miniflare } from "miniflare";
import { accountProfile, syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { v1Email } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { admitProviderSession, refreshProvider } from "../enrollment/provider-sync.mjs";
import { reasonOf } from "../workers/wire.mjs";
import { prepare, rawFixture } from "./fixtures.mjs";
import { fixture, text } from "./runtime.mjs";

const denied = { name: "Error", message: "unavailable" };
const identity = "https://identity.bitwarden.com";
const tokenUrl = identity + "/connect/token";
const syncUrl = "https://api.bitwarden.com/sync";
const vaultwardenOrigin = "https://vaultwarden.example.test";

function active(name = "v1") {
  const raw = rawFixture(name);
  const prepared = prepare(raw);
  const session = {
    ...prepared.binding,
    kdf: prepared.kdf,
    minimumSecurityVersion: prepared.minimumSecurityVersion,
    accessToken: raw.token.access_token,
    refreshToken: raw.token.refresh_token,
    expiresAt: Date.now() + 3_600_000,
    deviceIdentifier: crypto.randomUUID(),
  };
  return { session, prepared, sync: raw.sync };
}

function vaultwarden(changes = {}) {
  const { session } = active();
  const profile = {
    connectionId: accountProfile.connectionId,
    environment: { kind: "self-hosted", baseUrl: vaultwardenOrigin },
  };
  return {
    ...session,
    profile,
    accessToken: syntheticJwt({
      iss: vaultwardenOrigin + "|login",
      device: session.deviceIdentifier,
      ...changes,
    }),
  };
}

function renewal(claims = {}) {
  return {
    access_token: syntheticJwt({ ...claims, iat: Math.floor(Date.now() / 1000) }),
    refresh_token: "replacement",
    token_type: "bearer",
    expires_in: 300,
  };
}

test("Only a provider session with matching issuer, device, audience and subject is admitted", async () => {
  const { session } = active();
  const vw = vaultwarden();
  assert.ok(isDeepStrictEqual(admitProviderSession(vw), vw));
  assert.ok(isDeepStrictEqual(admitProviderSession(session), session));
  for (const change of [
    { iss: vaultwardenOrigin },
    { iss: vaultwardenOrigin + "|refresh" },
    { aud: "api" },
    { scope: ["api"] },
    { device: undefined },
    { device: crypto.randomUUID() },
    { client_id: "mobile" },
  ])
    assert.throws(() => admitProviderSession(vaultwarden(change)), denied);
  // A stored session keeps the server whose token it holds, in its exact form.
  for (const baseUrl of [
    "http://127.0.0.1",
    "https://another.example.test",
    vaultwardenOrigin + "/",
    vaultwardenOrigin + "/path",
  ]) {
    const profile = { ...vw.profile, environment: { kind: "self-hosted", baseUrl } };
    assert.throws(() => admitProviderSession({ ...vw, profile }), denied);
  }
  let requests = 0;
  const fetch = () => {
    requests++;
    throw new Error();
  };
  const changed = [
    { password: crypto.randomUUID() },
    { encryptedAccount: {} },
    { refreshToken: "" },
    { kdf: {} },
    { accountVersion: "v3" },
    { minimumSecurityVersion: 0 },
    { profile: { ...accountProfile, baseUrl: vaultwardenOrigin } },
    { expiresAt: Number.MAX_SAFE_INTEGER },
    { email: "other@example.test" },
    { userId: crypto.randomUUID() },
    { deviceIdentifier: 1 },
    ...[
      { iss: "https://identity.bitwarden.eu" },
      { iss: identity + "/" },
      { iss: undefined },
      { aud: "other" },
      { scope: undefined },
      { scope: ["offline_access"] },
      { client_id: "desktop" },
      { device: crypto.randomUUID() },
      { sub: "invalid" },
    ].map((claims) => ({ accessToken: syntheticJwt(claims) })),
  ];
  await Promise.all(
    changed.map((input) =>
      assert.rejects(refreshProvider({ ...session, ...input }, { fetch }), denied),
    ),
  );
  assert.equal(requests, 0);
});

test("A fresh provider read maps complete encrypted legacy, modern, Argon2id and organization accounts", async () => {
  for (const name of ["v1", "modern", "v2", "org"]) {
    const { prepared, session, sync } = active(name);
    const fetch = async (url, init) => {
      assert.ok(url === syncUrl && init.method === "GET" && !init.body);
      assert.ok(init.headers.Authorization === "Bearer " + session.accessToken);
      assert.ok(init.redirect === "manual" && init.credentials === "omit");
      assert.ok(init.cache === "no-store" && init.referrerPolicy === "no-referrer");
      return Response.json(sync);
    };
    const refreshed = await refreshProvider(session, { fetch });
    assert.ok(isDeepStrictEqual(refreshed.prepared, prepared));
    assert.ok(isDeepStrictEqual(refreshed.session, session));
  }
});

test("Renewal persists the next session before sync, even when the subsequent sync fails", async () => {
  const { session, sync } = active();
  const expiring = { ...session, expiresAt: Date.now() + 30_000 };
  const next = renewal();
  const steps = [];
  let saved;
  const fetch = async (url, init) => {
    if (url === tokenUrl) {
      steps.push("refresh");
      assert.ok(init.method === "POST" && !init.headers.Authorization);
      const fields = new URLSearchParams(init.body);
      assert.ok(fields.size === 3 && fields.get("client_id") === "browser");
      assert.ok(
        fields.get("grant_type") === "refresh_token" &&
          fields.get("refresh_token") === session.refreshToken,
      );
      return Response.json(next);
    }
    steps.push("sync");
    assert.ok(
      url === syncUrl && saved && init.headers.Authorization === "Bearer " + saved.accessToken,
    );
    return new Response(null, { status: 503 });
  };
  await assert.rejects(refreshProvider(expiring, { fetch }), denied);
  assert.equal(steps.length, 0);
  const onRotate = async (value) => {
    await Promise.resolve();
    steps.push("commit");
    saved = value;
    return true;
  };
  await assert.rejects(refreshProvider(expiring, { fetch, onRotate }), denied);
  assert.deepEqual(steps, ["refresh", "commit", "sync"]);
  assert.ok(saved.accessToken === next.access_token && saved.refreshToken === next.refresh_token);
  assert.ok(saved.expiresAt <= Date.now() + next.expires_in * 1000);
  assert.ok(expiring.refreshToken === session.refreshToken);
  delete next.refresh_token;
  const remaining = await refreshProvider(expiring, {
    fetch: async (url) => Response.json(url === tokenUrl ? next : sync),
    onRotate: (rotated) => {
      rotated.refreshToken = "foreign";
      return true;
    },
  });
  assert.ok(remaining.session.refreshToken === session.refreshToken);
});

test("Failed or cross-account renewals and refused durable writes never trigger a second request", async () => {
  const { session } = active();
  session.expiresAt = 1;
  const cases = [
    renewal({ sub: crypto.randomUUID() }),
    renewal({ email: "other@example.test" }),
    renewal({ client_id: "web" }),
    renewal({ iss: "https://identity.bitwarden.eu" }),
    renewal({ exp: 1 }),
    { ...renewal(), error: "invalid_grant" },
    { ...renewal(), refresh_token: "malformed token" },
    { ...renewal(), expires_in: -1 },
  ];
  for (const reply of cases) {
    const steps = [];
    const result = refreshProvider(session, {
      fetch: async () => {
        steps.push("refresh");
        return Response.json(reply);
      },
      onRotate: () => {
        steps.push("commit");
        return true;
      },
    });
    await assert.rejects(result, denied);
    assert.deepEqual(steps, ["refresh"]);
  }
  for (const onRotate of [
    () => false,
    () => {
      throw new Error("must be withheld");
    },
  ]) {
    let requests = 0;
    const fetch = async () => {
      requests++;
      return Response.json(renewal());
    };
    await assert.rejects(refreshProvider(session, { fetch, onRotate }), denied);
    assert.equal(requests, 1);
  }
});

test("Sync refuses malformed, partial, mismatched or redirected data and honors cancellation", async () => {
  const { session, sync } = active();
  const invalid = [
    () => new Response(null, { status: 401 }),
    () => Response.redirect(syncUrl),
    () => new Response(JSON.stringify(sync), { headers: { "Content-Type": "text/plain" } }),
    () => Response.json(sync, { headers: { "Content-Length": "20000000" } }),
    () => Response.json({ ...sync, profile: { ...sync.profile, id: crypto.randomUUID() } }),
    () =>
      Response.json({ ...sync, profile: { ...sync.profile, securityStamp: crypto.randomUUID() } }),
    () => Response.json({ ...sync, ciphers: [...sync.ciphers, ...sync.ciphers] }),
    () => Response.json({ ...sync, ciphers: [{ ...sync.ciphers[0], partialData: "unavailable" }] }),
    () =>
      Response.json({
        ...sync,
        ciphers: [{ ...sync.ciphers[0], organizationId: crypto.randomUUID() }],
      }),
    () =>
      Response.json({ ...sync, ciphers: [...sync.ciphers, { id: sync.ciphers[0].id, type: 5 }] }),
    () =>
      Response.json({
        ...sync,
        ciphers: [{ id: crypto.randomUUID(), type: 5, folderId: "invalid" }],
      }),
    () => Response.json(rawFixture("v2").sync),
    () => {
      throw new Error("must be withheld");
    },
  ];
  await Promise.all(
    invalid.map((make) =>
      assert.rejects(refreshProvider(session, { fetch: async () => make() }), denied),
    ),
  );
  const controller = new AbortController();
  let calls = 0;
  const options = {
    signal: controller.signal,
    fetch: async () => {
      calls++;
      controller.abort(new Error("must be withheld"));
      return new Promise(() => {});
    },
  };
  await assert.rejects(refreshProvider(session, options), denied);
  await assert.rejects(refreshProvider(session, options), denied);
  assert.equal(calls, 1);
});

test("The log learns why a request ended, without the text of a foreign error", async (t) => {
  const { session, sync } = active();
  const large = JSON.stringify(sync) + " ".repeat(16 * 1024 * 1024);
  const json = { headers: { "Content-Type": "application/json" } };
  const endings = [
    [() => new Response(null, { status: 503 }), "sync: status 503"],
    [() => Response.redirect(syncUrl), "sync: redirected"],
    [
      () => new Response("{}", { headers: { "Content-Type": "text/html" } }),
      "sync: invalid-response",
    ],
    [() => new Response("{", json), "sync: invalid-response"],
    [() => new Response(large, json), "sync: response-too-large"],
    [() => Promise.reject(new TypeError("must be withheld")), "sync: TypeError"],
  ];
  const ends = (options, reason) =>
    assert.rejects(refreshProvider(session, options), (error) => {
      assert.equal(error.message, "unavailable");
      assert.equal(reasonOf(error), reason);
      return true;
    });
  for (const [answer, reason] of endings) await ends({ fetch: async () => answer() }, reason);
  const signal = AbortSignal.abort(new Error("must be withheld"));
  await ends({ signal, fetch: assert.fail }, "sync: aborted");
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const fetch = () => {
    queueMicrotask(() => t.mock.timers.tick(15_000));
    return new Promise(() => {});
  };
  await ends({ fetch }, "sync: no answer in time");
});

test("The standalone Sync adapter performs renewal in workerd with no SDK or browser transport", async () => {
  const { session, sync } = active();
  const source = readFileSync(".build/provider-sync.mjs", "utf8");
  assert.ok(!/WebAssembly|masterPasswordHash|sdk-internal|send-email-login/u.test(source));
  const worker = fixture(
    "provider",
    `
    import { refreshProvider } from "./provider-sync.mjs";
    export default {
      async fetch(_, env) {
        try {
          let committed;
          const { session, prepared } = await refreshProvider(JSON.parse(env.INPUT), {
            onRotate(value) { committed = value; return true; },
          });
          if (committed.accessToken !== session.accessToken || prepared.ciphers.length !== 1)
            throw new Error();
          return new Response(null, {status: 204});
        } catch {
          return new Response(null, {status: 403});
        }
      },
    };`,
    { INPUT: text(JSON.stringify({ ...session, expiresAt: 1 })) },
  );
  worker.config.manifest.modules["provider-sync.mjs"] = { type: "esm", contents: source };
  const next = renewal({ email: v1Email });
  const steps = [];
  worker.dev.outboundService.handler = (req) => {
    if (req.url === tokenUrl && req.method === "POST") {
      steps.push("refresh");
      return Response.json(next);
    }
    if (req.url === syncUrl && req.headers.get("Authorization") === "Bearer " + next.access_token) {
      steps.push("sync");
      return Response.json(sync);
    }
    steps.push("unexpected");
    return new Response(null, { status: 403 });
  };
  const mf = new Miniflare({ log: new Log(LogLevel.ERROR), cf: false, workers: [worker] });
  try {
    const reply = await mf.dispatchFetch("https://worker.example.test");
    assert.deepEqual(steps, ["refresh", "sync"]);
    assert.equal(reply.status, 204);
  } finally {
    await mf.dispose();
  }
});
