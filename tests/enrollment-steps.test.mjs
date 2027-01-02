import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { AccountStore } from "../workers/state.mjs";
import { newTicket } from "../workers/ticket.mjs";
import { accountLabelOf, finish, relay } from "../workers/vault/enrollment.mjs";
import { database, masterPasswordHash, prelogin, setup } from "./registered.mjs";
import { compare } from "./setup.mjs";

const denied = { name: "Error", message: "unavailable" };
const newKey = () => randomBytes(32).toString("base64url");
const empty = (t) => new AccountStore(database(t), newKey());
const connected = { session: true, enrollment: true };

test("A connection starts to the server of the ticket, in its exact form only", async (t) => {
  const own = "https://vaultwarden.example.test";
  for (const chosen of ["cloud-us", "cloud-eu", own, own + ":8443"]) {
    const store = empty(t);
    await store.begin(store.status().id, newTicket(chosen));
    assert.equal((await store.load()).value.ticket.server, chosen);
    await assert.rejects(accountLabelOf(store), denied);
  }
  for (const other of [
    "vaultwarden",
    "http://vaultwarden.example.test",
    "http://localhost",
    own + "/",
    own + "/path",
    own + ":443",
    "https://user@vaultwarden.example.test",
    "https://*.example.test",
    "HTTPS://vaultwarden.example.test",
    undefined,
  ]) {
    assert.throws(() => newTicket(other), denied);
    const store = empty(t);
    const ticket = { ...newTicket("cloud-us"), server: other };
    await assert.rejects(store.begin(store.status().id, ticket), denied);
    assert.equal(store.status().phase, "empty");
  }
});

test("Expiry clears a pending key and a delayed alarm cannot revoke a newer account", async (t) => {
  const store = empty(t);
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
  await store.swap(await store.load(), "active", connected);
  await store.expire(alarm);
  assert.deepEqual(await store.ownerStatus(), { phase: "active", id: next.id });
});

test("An owner can revoke unreadable state without ever opening its protected contents", async (t) => {
  const storage = database(t);
  const store = new AccountStore(storage, newKey());
  const ticket = newTicket("cloud-us");
  await store.begin(store.status().id, ticket);
  await store.swap(await store.load(), "active", connected);
  const retired = new AccountStore(storage, newKey());
  await assert.rejects(retired.load(), denied);
  assert.deepEqual(await retired.ownerStatus(), { phase: "unusable", id: ticket.id });
  assert.ok(retired.revoke(ticket.id));
  assert.equal((await store.load()).phase, "empty");
  assert.equal(retired.revoke(ticket.id), false);
});

test("An enrollment takes ordered sealed steps and only the provider's bound V2 session", (t) =>
  compare("v2", async ({ enrollment }) => {
    const attempt = await setup(t, "v2", enrollment);
    const { store, deps, id, calls, challenges, packet, submit, delivery, password } = attempt;
    const { sync, session, digest, unlocked } = attempt;
    const send = { ...password, op: "send-email" };
    const mfa = { ...password, twoFactor: { provider: 1, code: "123456" } };
    const verified = { ...mfa, newDeviceOtp: "654321" };
    challenges.push(
      { error: "invalid_grant", TwoFactorProviders: [1, 7] },
      { error: "device_error", error_description: "New device verification required" },
    );
    await assert.rejects(submit(0, password), denied);
    await assert.rejects(submit(1, prelogin), denied);
    await assert.rejects(relay(deps, id, 7, "invalid"), denied);
    await assert.rejects(relay(deps, id, 0, await packet(0, prelogin, {})), denied);
    await assert.rejects(relay(deps, id, 0, await packet(1, prelogin)), denied);
    await assert.rejects(finish(deps, id, await delivery()), denied);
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
    const before = (await store.load()).value;
    const pending = JSON.stringify(before);
    for (const excluded of [
      masterPasswordHash,
      '"123456"',
      '"654321"',
      session.accessToken,
      session.refreshToken,
      '"ciphers"',
    ])
      assert.ok(!pending.includes(excluded));

    const complete = async (changes) => finish(deps, id, await delivery(changes));
    await assert.rejects(complete({ digest: "0".repeat(64) }), denied);
    await assert.rejects(complete({ extra: true }), denied);
    const elsewhere = { kind: "self-hosted", baseUrl: "https://vaultwarden.example.test" };
    for (const patch of [
      { accountVersion: "v1" },
      { minimumSecurityVersion: 1 },
      { kdf: { pBKDF2: { iterations: 100_000 } } },
      { accessToken: syntheticJwt({ client_id: "web", device: session.deviceIdentifier, tag: 2 }) },
      { refreshToken: "foreign" },
      { deviceIdentifier: crypto.randomUUID() },
      { profile: { ...session.profile, connectionId: "other" } },
      { profile: { ...session.profile, environment: { kind: "cloud", region: "eu" } } },
      {
        profile: { ...session.profile, environment: elsewhere },
        accessToken: syntheticJwt({
          iss: elsewhere.baseUrl + "|login",
          client_id: "web",
          device: session.deviceIdentifier,
        }),
      },
      { expiresAt: 1 },
      { password: crypto.randomUUID() },
    ])
      await assert.rejects(complete({ session: { ...session, ...patch } }), denied);
    const { metadata, profile } = unlocked;
    for (const patch of [
      { profile: { ...profile, environment: { kind: "cloud", region: "eu" } } },
      { metadata: { ...metadata, connectionId: "other" } },
      { metadata: { ...metadata, securityVersion: 3 } },
      { metadata: { ...metadata, extra: 1 } },
      { userKey: "" },
      { password: crypto.randomUUID() },
    ])
      await assert.rejects(complete({ enrollment: { ...unlocked, ...patch } }), denied);
    // None of these used up the step or asked the provider.
    assert.deepEqual((await store.load()).value, before);
    assert.equal(calls.length, 6);
    assert.equal(await complete(), true);
    assert.equal(calls.at(-1), "sync");
    await assert.rejects(complete(), denied);
    await assert.rejects(submit(0, prelogin), denied);
    const { account, snapshotId, ...saved } = (await store.load()).value;
    assert.deepEqual(saved, { session, enrollment: unlocked, digest });
    assert.ok(/^[0-9a-f]{64}$/u.test(account) && snapshotId);
    assert.deepEqual(await accountLabelOf(store), { email: session.email, server: "cloud-us" });
  }));

test("A conflicting, lost or expired relay attempt never repeats provider authentication", async (t) => {
  const { upstream, deps, id, packet, calls, submit, password } = await setup(t, "v1");
  const request = await packet(0, prelogin);
  const results = await Promise.allSettled([
    relay(deps, id, 0, request),
    relay(deps, id, 0, request),
  ]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.deepEqual(calls, ["prelogin"]);
  upstream.fetch = async () => {
    calls.push("lost");
    throw new Error("private failure");
  };
  await assert.rejects(submit(1, password), denied);
  await assert.rejects(submit(1, password), denied);
  assert.deepEqual(calls, ["prelogin", "lost"]);
  const another = await setup(t, "v1");
  const pending = await another.packet(0, prelogin);
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  t.mock.timers.tick(240_001);
  await assert.rejects(relay(another.deps, another.id, 0, pending), denied);
  assert.equal(another.calls.length, 0);
});

test("Revocation while enrollment is in flight wins over late provider replies", async (t) => {
  const { store, upstream, id, submit } = await setup(t, "v1");
  upstream.fetch = async () => {
    store.revoke(id);
    return Response.json({ kdf: 0, kdfIterations: 100_000 });
  };
  await assert.rejects(submit(0, prelogin), denied);
  assert.equal(store.status().phase, "empty");
});

test("The last step connects exactly the account that the owner saw, or nothing", (t) =>
  compare("v1", async ({ enrollment }) => {
    const begin = async () => {
      const attempt = await setup(t, "v1", enrollment);
      await attempt.authorize();
      return { ...attempt, payload: await attempt.delivery() };
    };
    for (const spoil of [
      // An edit at the provider since the owner's read.
      ({ raw }) => {
        raw.sync.ciphers = [];
      },
      ({ upstream }) => {
        upstream.fetch = async () => new Response(null, { status: 503 });
      },
      ({ upstream }) => {
        upstream.openSnapshot = () => Promise.reject(new Error("private failure"));
      },
      ({ upstream, store, id }) => {
        const { openSnapshot } = upstream;
        upstream.openSnapshot = (...args) => {
          store.revoke(id);
          return openSnapshot(...args);
        };
      },
    ]) {
      const attempt = await begin();
      const { store, deps, id, payload } = attempt;
      spoil(attempt);
      await assert.rejects(finish(deps, id, payload), denied);
      // Nothing of a failed attempt stays, and nobody can send it again.
      const { phase, id: next } = store.status();
      assert.ok(phase === "empty" && next !== id);
      await assert.rejects(finish(deps, id, payload), denied);
    }
    // A second delivery of the same step cannot end the one that succeeds.
    const { store, deps, id, payload, upstream } = await begin();
    const { fetch } = upstream;
    const asked = Promise.withResolvers();
    const held = Promise.withResolvers();
    upstream.fetch = async (...args) => {
      asked.resolve();
      await held.promise;
      return fetch(...args);
    };
    const first = finish(deps, id, payload);
    await asked.promise;
    await assert.rejects(finish(deps, id, payload), denied);
    held.resolve();
    assert.equal(await first, true);
    await assert.rejects(finish(deps, id, payload), denied);
    assert.deepEqual(store.status(), { id, phase: "active" });
  }));

test("An enrollment that took too long cannot be finished", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { store, deps, id, delivery, authorize, ticket } = await setup(t, "v1", enrollment);
    await authorize();
    const payload = await delivery();
    t.mock.timers.enable({ apis: ["Date"], now: ticket.expiresAt });
    await assert.rejects(finish(deps, id, payload), denied);
    assert.equal(store.status().phase, "pending");
  }));
