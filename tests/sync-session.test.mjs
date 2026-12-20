import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import { syntheticJwt } from "pateat/packages/bitwarden/src/__fixtures__/account";
import { v1Email } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { recipient, seal, unsealResponse } from "../workers/protection.mjs";
import { AccountStore } from "../workers/state.mjs";
import { stage, relay, pull, confirm } from "../workers/sync/session.mjs";
import { activate as activateVault } from "../workers/vault/account.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { binding, connectionId, newTicket } from "../workers/ticket.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { admitPreparedBitwardenAccount } from "pateat/packages/bitwarden/src/account";
import { prepare, rawFixture, requireOk } from "./fixtures.mjs";
import { compare } from "./setup.mjs";

const denied = { name: "Error", message: "unavailable" };
const prelogin = { op: "prelogin", email: v1Email };
const identity = "https://identity.bitwarden.com";
const api = "https://api.bitwarden.com";
const masterPasswordHash = randomBytes(32).toString("base64");

// Exercise the production encrypted row and conditional SQL updates
// against a fresh in-memory database, including interleaving operations.
function database(t, role = "sync", capture) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const sql = {
    exec(statement, ...args) {
      const query = db.prepare(statement);
      return query.columns().length
        ? { one: () => query.get(...args) }
        : { rowsWritten: query.run(...args).changes };
    },
  };
  capture?.(sql);
  return new AccountStore({ sql }, role, randomBytes(32).toString("base64url"));
}

test("Expiry clears a pending key and a delayed alarm cannot revoke a newer account", async (t) => {
  const store = database(t);
  const ticket = newTicket("cloud-us");
  await store.begin(store.status().id, ticket);
  let scheduled;
  const alarm = {
    setAlarm(time) {
      scheduled = time;
    },
  };
  await store.expire(alarm);
  assert.equal(scheduled, ticket.expiresAt);
  const clock = t.mock.method(Date, "now", () => ticket.expiresAt + 1);
  await store.expire(alarm);
  assert.equal(store.status().phase, "empty");
  assert.equal(store.revoke(ticket.id), false);
  clock.mock.restore();
  const next = newTicket("cloud-eu");
  await store.begin(store.status().id, next);
  await store.swap(await store.load(), "active", { session: true });
  await store.expire(alarm);
  assert.deepEqual(await store.ownerStatus(), { phase: "active", id: next.id });
});

test("An owner can revoke unreadable state without ever opening its protected contents", async (t) => {
  for (const role of ["sync", "vault"]) {
    let sql;
    const store = database(t, role, (value) => {
      sql = value;
    });
    const ticket = newTicket("cloud-us");
    await store.begin(store.status().id, ticket);
    await store.swap(
      await store.load(),
      "active",
      role === "sync" ? { session: true } : { enrollment: true },
    );
    const retired = new AccountStore({ sql }, role, randomBytes(32).toString("base64url"));
    await assert.rejects(retired.load(), denied);
    assert.deepEqual(await retired.ownerStatus(), { phase: "incomplete", id: ticket.id });
    assert.ok(retired.revoke(ticket.id));
    assert.equal((await store.load()).phase, "empty");
    assert.equal(retired.revoke(ticket.id), false);
  }
});

async function setup(t, name = "v1") {
  const store = database(t);
  const ticket = newTicket("cloud-us");
  const { id } = ticket;
  const publicKey = await store.begin(store.status().id, ticket);
  const reply = await recipient();
  const deviceIdentifier = crypto.randomUUID();
  const claims = { client_id: "web", device: deviceIdentifier };
  const raw = rawFixture(name);
  raw.token.access_token = syntheticJwt(claims);
  const prepared = prepare(raw);
  prepared.binding.profile = { ...prepared.binding.profile, connectionId };
  if (name === "v2") prepared.minimumSecurityVersion = 2;
  const ciphertext = JSON.stringify(
    requireOk(admitPreparedBitwardenAccount(prepared, prepared.binding.profile)),
  );
  const digest = await fingerprint(ciphertext);
  const session = {
    ...prepared.binding,
    deviceIdentifier,
    kdf: prepared.kdf,
    minimumSecurityVersion: prepared.minimumSecurityVersion,
    expiresAt: Date.now() + 600_000,
    accessToken: raw.token.access_token,
    refreshToken: raw.token.refresh_token,
  };
  const rotated = {
    token_type: "Bearer",
    access_token: syntheticJwt({ ...claims, iat: Math.floor(Date.now() / 1000) }),
    refresh_token: "new-session",
    expires_in: 3600,
  };
  const password = { ...prelogin, op: "password", masterPasswordHash, deviceIdentifier };
  const sync = { op: "sync", accessToken: session.accessToken };
  const packet = (index, request, replyKey = reply.publicKey) =>
    seal(publicKey, "sync", binding(ticket, "relay-" + index), { replyKey, request });
  const submit = async (index, request) => {
    const payload = await packet(index, request);
    const response = await relay(store, id, index, payload);
    return unsealResponse(reply.privateKey, binding(ticket, "response-" + index), response);
  };
  const delivery = (content = { session, digest }) =>
    seal(publicKey, "sync", binding(ticket, "stage"), content);
  const calls = [];
  const challenges = [];
  store.fetch = async (url, init) => {
    const { value, phase } = await store.load();
    if (phase === "pending") assert.ok(value.busy && !value.privateKey);
    if (url === identity + "/accounts/prelogin/password") {
      calls.push("prelogin");
      return Response.json({ kdf: 0, kdfIterations: 100_000 });
    }
    if (url === api + "/two-factor/send-email-login") {
      calls.push("send-email");
      return new Response(null, { status: 200 });
    }
    if (url === identity + "/connect/token") {
      const form = new URLSearchParams(init.body);
      if (form.get("grant_type") === "refresh_token") {
        calls.push("refresh");
        assert.ok(
          value.rotating && !value.session && form.get("refresh_token") === session.refreshToken,
        );
        return Response.json(rotated);
      }
      calls.push("password");
      assert.ok(form.get("deviceIdentifier") === deviceIdentifier);
      assert.ok(form.get("password") === masterPasswordHash);
      return challenges.length
        ? Response.json(challenges.shift(), { status: 400 })
        : Response.json(raw.token);
    }
    assert.ok(url === api + "/sync" && init.method === "GET");
    if (phase === "active") {
      assert.ok(value.readUntil > Date.now() && !value.ready);
      assert.ok(init.headers.Authorization === "Bearer " + value.session.accessToken);
    }
    calls.push("sync");
    return Response.json(raw.sync);
  };
  const authorize = async () => {
    await submit(0, prelogin);
    await submit(1, password);
    await submit(2, sync);
  };
  const activate = async () => {
    await authorize();
    assert.equal(await stage(store, id, await delivery()), true);
  };
  return {
    store,
    ticket,
    id,
    calls,
    challenges,
    packet,
    submit,
    delivery,
    authorize,
    activate,
    password,
    sync,
    session,
    digest,
    ciphertext,
    raw,
    rotated,
  };
}

test("Sync consumes ordered sealed ceremonies and stages only the provider's bound V2 session", async (t) => {
  const {
    store,
    id,
    calls,
    challenges,
    packet,
    submit,
    delivery,
    password,
    sync,
    session,
    digest,
    ciphertext,
  } = await setup(t, "v2");
  const send = { ...password, op: "send-email" };
  const mfa = { ...password, twoFactor: { provider: 1, code: "123456" } };
  const verified = { ...mfa, newDeviceOtp: "654321" };
  challenges.push(
    { error: "invalid_grant", TwoFactorProviders: [1, 7] },
    { error: "device_error", error_description: "New device verification required" },
  );
  await assert.rejects(submit(0, password), denied);
  await assert.rejects(submit(1, prelogin), denied);
  await assert.rejects(relay(store, id, 7, "invalid"), denied);
  await assert.rejects(relay(store, id, 0, await packet(0, prelogin, {})), denied);
  await assert.rejects(relay(store, id, 0, await packet(1, prelogin)), denied);
  await assert.rejects(stage(store, id, await delivery()), denied);
  assert.equal(calls.length, 0);
  await submit(0, prelogin);
  await assert.rejects(submit(1, send), denied);
  await assert.rejects(submit(1, { ...password, email: "other@example.test" }), denied);
  await assert.rejects(submit(1, mfa), denied);
  assert.ok((await submit(1, password)).kind === "mfa-required");
  await assert.rejects(submit(2, { ...send, deviceIdentifier: crypto.randomUUID() }), denied);
  await assert.rejects(submit(2, { ...mfa, twoFactor: { provider: 0, code: "123456" } }), denied);
  assert.ok((await submit(2, send)).kind === "sent");
  await assert.rejects(submit(3, send), denied);
  assert.ok((await submit(3, mfa)).kind === "new-device-verification-required");
  await assert.rejects(submit(4, mfa), denied);
  assert.ok((await submit(4, verified)).kind === "authenticated");
  await assert.rejects(submit(5, { ...sync, accessToken: syntheticJwt() }), denied);
  await submit(5, sync);
  await assert.rejects(submit(6, sync), denied);
  assert.deepEqual(calls, ["prelogin", "password", "send-email", "password", "password", "sync"]);
  const pending = JSON.stringify((await store.load()).value);
  for (const excluded of [
    masterPasswordHash,
    '"123456"',
    '"654321"',
    session.accessToken,
    session.refreshToken,
    '"ciphers"',
  ])
    assert.ok(!pending.includes(excluded));

  const attempt = async (content) => stage(store, id, await delivery(content));
  await assert.rejects(attempt({ session, digest: "0".repeat(64) }), denied);
  await assert.rejects(attempt({ session, digest, extra: true }), denied);
  for (const patch of [
    { accountVersion: "v1" },
    { minimumSecurityVersion: 1 },
    { kdf: { pBKDF2: { iterations: 100_000 } } },
    { accessToken: syntheticJwt({ client_id: "web", device: session.deviceIdentifier, tag: 2 }) },
    { refreshToken: "foreign" },
    { deviceIdentifier: crypto.randomUUID() },
    { profile: { ...session.profile, connectionId: "other" } },
    { expiresAt: 1 },
    { password: crypto.randomUUID() },
  ])
    await assert.rejects(attempt({ session: { ...session, ...patch }, digest }), denied);
  assert.equal(await confirm(store, id, digest), false);
  assert.equal(await attempt({ session, digest }), true);
  await assert.rejects(attempt({ session, digest }), denied);
  await assert.rejects(submit(0, prelogin), denied);
  const saved = (await store.load()).value;
  assert.ok(!saved.privateKey && !saved.ticket && !saved.flow && !saved.prepared);
  assert.ok(isDeepStrictEqual(saved.session, session));
  assert.ok((await pull(store, id)) === ciphertext);
  assert.ok(await confirm(store, id, digest));
  assert.equal(await confirm(store, id, "0".repeat(64)), false);
  assert.equal(await confirm(store, crypto.randomUUID(), digest), false);
});

test("A conflicting, lost or expired relay attempt never repeats provider authentication", async (t) => {
  const { store, id, packet, calls, submit, password } = await setup(t);
  const request = await packet(0, prelogin);
  const results = await Promise.allSettled([
    relay(store, id, 0, request),
    relay(store, id, 0, request),
  ]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.deepEqual(calls, ["prelogin"]);
  store.fetch = async () => {
    calls.push("lost");
    throw new Error("private failure");
  };
  await assert.rejects(submit(1, password), denied);
  await assert.rejects(submit(1, password), denied);
  assert.deepEqual(calls, ["prelogin", "lost"]);
  const another = await setup(t);
  const pending = await another.packet(0, prelogin);
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  t.mock.timers.tick(240_001);
  await assert.rejects(relay(another.store, another.id, 0, pending), denied);
  assert.equal(another.calls.length, 0);
});

test("Revocation while enrollment is in flight wins over late provider replies", async (t) => {
  const { store, id, submit } = await setup(t);
  store.fetch = async () => {
    store.revoke(id);
    return Response.json({ kdf: 0, kdfIterations: 100_000 });
  };
  await assert.rejects(submit(0, prelogin), denied);
  assert.equal(store.status().phase, "empty");
});

test("A serialized read can recover from failure and confirms only the latest successful pull", async (t) => {
  const { store, id, activate, digest, ciphertext, raw } = await setup(t);
  await activate();
  const fetch = store.fetch;
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  store.fetch = async () => {
    entered.resolve();
    await release.promise;
    throw new Error("private failure");
  };
  const reading = pull(store, id);
  await entered.promise;
  await assert.rejects(pull(store, id), denied);
  assert.equal(await confirm(store, id, digest), false);
  release.resolve();
  await assert.rejects(reading, denied);
  assert.equal(await confirm(store, id, digest), false);
  store.fetch = fetch;
  assert.ok((await pull(store, id)) === ciphertext);
  assert.ok(await confirm(store, id, digest));
  raw.sync.ciphers[0].favorite = !raw.sync.ciphers[0].favorite;
  const changed = await pull(store, id);
  const updated = await fingerprint(changed);
  assert.ok(
    updated !== digest && JSON.parse(changed).ciphers[0].favorite === raw.sync.ciphers[0].favorite,
  );
  assert.equal(await confirm(store, id, digest), false);
  assert.ok(await confirm(store, id, updated));
  raw.sync.ciphers = [];
  const empty = await pull(store, id);
  assert.equal(JSON.parse(empty).ciphers.length, 0);
  assert.equal(await confirm(store, id, updated), false);
  assert.ok(await confirm(store, id, await fingerprint(empty)));
  raw.sync.profile.id = crypto.randomUUID();
  await assert.rejects(pull(store, id), denied);
  assert.equal(await confirm(store, id, await fingerprint(empty)), false);
});

test("A provider row reorder cannot invalidate an unchanged digest, including unsupported markers", async (t) => {
  const { store, id, activate, raw, digest } = await setup(t);
  await activate();
  raw.sync.ciphers.push(
    { id: crypto.randomUUID(), type: 5 },
    { id: crypto.randomUUID(), type: 9 },
    { ...structuredClone(raw.sync.ciphers[0]), id: crypto.randomUUID() },
  );
  const changed = await pull(store, id);
  const updated = await fingerprint(changed);
  assert.ok(updated !== digest && JSON.parse(changed).unavailableItems.length === 2);
  raw.sync.ciphers.reverse();
  assert.ok((await pull(store, id)) === changed);
  assert.ok(await confirm(store, id, updated));
});

test("An in-flight ordinary change cannot restore access after the owner revokes", async (t) => {
  const { store, id, activate, raw, digest } = await setup(t);
  await activate();
  raw.sync.ciphers = [];
  const fetch = store.fetch;
  store.fetch = async (url, init) => {
    const reply = await fetch(url, init);
    store.revoke(id);
    return reply;
  };
  await assert.rejects(pull(store, id), denied);
  assert.equal(await confirm(store, id, digest), false);
  assert.equal(store.status().phase, "empty");
});

test("Sync durably replaces credentials before the next read and never retries a spent refresh", async (t) => {
  const { store, id, session, activate, digest, ciphertext, rotated, calls } = await setup(t);
  session.expiresAt = Date.now() + 10_000;
  await activate();
  const fetch = store.fetch;
  store.fetch = async (url, init) => {
    if (init.method === "POST") return fetch(url, init);
    const saved = (await store.load()).value;
    assert.ok(saved.session.refreshToken === rotated.refresh_token);
    calls.push("unreachable");
    throw new Error("lost read");
  };
  await assert.rejects(pull(store, id), denied);
  assert.equal(await confirm(store, id, digest), false);
  store.fetch = fetch;
  assert.ok((await pull(store, id)) === ciphertext);
  assert.deepEqual(calls, ["prelogin", "password", "sync", "refresh", "unreachable", "sync"]);
});

for (const scenario of ["ambiguous", "revoked"]) {
  test("A failed " + scenario + " rotation cannot replay or revive credentials", async (t) => {
    const { store, id, session, activate, rotated, digest } = await setup(t);
    session.expiresAt = Date.now() + 10_000;
    await activate();
    let attempts = 0;
    store.fetch = async () => {
      attempts++;
      const { value } = await store.load();
      assert.ok(value.rotating && !value.session);
      if (scenario === "revoked") {
        store.revoke(id);
        return Response.json(rotated);
      }
      throw new Error("ambiguous outcome");
    };
    await assert.rejects(pull(store, id), denied);
    await assert.rejects(pull(store, id), denied);
    assert.equal(await confirm(store, id, digest), false);
    assert.equal(attempts, 1);
  });
}

test("A stale read claim can be replaced, but its late response cannot undo the new claim", async (t) => {
  const { store, id, activate, digest, ciphertext } = await setup(t);
  await activate();
  const fetch = store.fetch;
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  store.fetch = async (url, init) => {
    const result = await fetch(url, init);
    entered.resolve();
    await release.promise;
    return result;
  };
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const stale = pull(store, id);
  await entered.promise;
  t.mock.timers.tick(45_001);
  store.fetch = fetch;
  assert.ok((await pull(store, id)) === ciphertext);
  release.resolve();
  await assert.rejects(stale, denied);
  assert.ok(await confirm(store, id, digest));
});

test("A provider edit between the owner's initial digest and Vault activation cannot be auto-approved", (t) =>
  compare("v1", async ({ enrollment }) => {
    for (const changed of [false, true]) {
      const sync = await setup(t);
      const vault = database(t, "vault");
      const publicKey = await vault.begin(vault.status().id, sync.ticket);
      await sync.activate();
      const payload = await seal(publicKey, "vault", binding(sync.ticket, "stage"), {
        enrollment: {
          ...enrollment,
          profile: sync.session.profile,
          metadata: { ...enrollment.metadata, connectionId },
        },
        digest: sync.digest,
      });
      const source = {
        pull: (id) => pull(sync.store, id),
        confirm: (id, digest) => confirm(sync.store, id, digest),
      };
      if (changed) sync.raw.sync.ciphers = [];
      const result = activateVault(vault, source, openSnapshot, sync.id, payload);
      if (changed) {
        await assert.rejects(result, denied);
        assert.equal(vault.status().phase, "pending");
        assert.equal(await source.confirm(sync.id, sync.digest), false);
      } else {
        assert.equal(await result, true);
        assert.equal(vault.status().phase, "active");
      }
    }
  }));
