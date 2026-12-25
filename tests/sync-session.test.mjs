import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import { syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { seal } from "../workers/protection.mjs";
import { AccountStore } from "../workers/state.mjs";
import { account, stage, relay, pull, confirm, lost } from "../workers/sync/session.mjs";
import { activate as activateVault } from "../workers/vault/account.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { binding, connectionId, newTicket } from "../workers/ticket.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { database, masterPasswordHash, prelogin, setup } from "./registered.mjs";
import { compare } from "./setup.mjs";

const denied = { name: "Error", message: "unavailable" };
test("Sync starts a connection to the server of the ticket, in its exact form only", async (t) => {
  const own = "https://vaultwarden.example.test";
  for (const chosen of ["cloud-us", "cloud-eu", own, own + ":8443"]) {
    const store = database(t);
    await store.begin(store.status().id, newTicket(chosen));
    assert.equal((await store.load()).value.ticket.server, chosen);
    await assert.rejects(account(store), denied);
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
    const store = database(t);
    const ticket = { ...newTicket("cloud-us"), server: other };
    await assert.rejects(store.begin(store.status().id, ticket), denied);
    assert.equal(store.status().phase, "empty");
  }
});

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
    { profile: { ...session.profile, environment: { kind: "cloud", region: "eu" } } },
    {
      profile: {
        ...session.profile,
        environment: { kind: "self-hosted", baseUrl: "https://vaultwarden.example.test" },
      },
      accessToken: syntheticJwt({
        iss: "https://vaultwarden.example.test|login",
        client_id: "web",
        device: session.deviceIdentifier,
      }),
    },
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
  assert.deepEqual(await account(store), { email: session.email, server: "cloud-us" });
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
    assert.equal(await lost(store, id), false);
    store.fetch = async () => {
      attempts++;
      const { value } = await store.load();
      assert.ok(value.rotating && !value.session);
      assert.equal(await lost(store, id), false);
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
    assert.equal(await lost(store, id), true);
  });
}

test("An interrupted refresh counts as lost once its time is over", async (t) => {
  const { store, id, activate, digest } = await setup(t);
  await activate();
  assert.equal(await lost(store, id), false);
  assert.equal(await lost(store, crypto.randomUUID()), true);
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const refreshing = { digest, rotating: true, until: Date.now() + 1000 };
  await store.swap(await store.load(), "active", refreshing);
  assert.equal(await lost(store, id), false);
  t.mock.timers.tick(1000);
  assert.equal(await lost(store, id), true);
  // Records from before this had a deadline.
  await store.swap(await store.load(), "active", { digest, rotating: true });
  assert.equal(await lost(store, id), true);
  store.revoke(id);
  assert.equal(await lost(store, id), true);
});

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
  const { sourceId } = (await store.load()).value;
  t.mock.timers.tick(45_001);
  store.fetch = fetch;
  assert.ok((await pull(store, id)) === ciphertext);
  release.resolve();
  await assert.rejects(stale, denied);
  assert.ok(await confirm(store, id, digest));
  assert.equal(await confirm(store, id, digest, sourceId), false);
});

test("A provider edit between the owner's initial digest and Vault activation cannot be auto-approved", (t) =>
  compare("v1", async ({ enrollment }) => {
    for (const changed of [false, true, "server"]) {
      const sync = await setup(t);
      const vault = database(t, "vault");
      // The other half of an enrollment never accepts a different server.
      const ticket = changed === "server" ? { ...sync.ticket, server: "cloud-eu" } : sync.ticket;
      const publicKey = await vault.begin(vault.status().id, ticket);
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
      if (changed === true) sync.raw.sync.ciphers = [];
      const result = activateVault(vault, source, openSnapshot, sync.id, payload);
      if (changed) {
        await assert.rejects(result, denied);
        assert.equal(vault.status().phase, "pending");
        assert.equal(await source.confirm(sync.id, sync.digest), changed === "server");
      } else {
        assert.equal(await result, true);
        assert.equal(vault.status().phase, "active");
      }
    }
  }));
