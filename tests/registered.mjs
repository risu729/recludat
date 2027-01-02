import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { syntheticJwt } from "../packages/provider/src/__fixtures__/account";
import { v1Email } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { openSnapshot } from "../.build/bw_client.js";
import { recipient, seal, unsealResponse } from "../workers/protection.mjs";
import { migrate } from "../workers/schema.mjs";
import { AccountStore } from "../workers/state.mjs";
import { Account } from "../workers/vault/account.mjs";
import { finish, relay } from "../workers/vault/enrollment.mjs";
import { binding, connectionId, newTicket } from "../workers/ticket.mjs";
import { fingerprint } from "../workers/wire.mjs";
import { admitPreparedBitwardenAccount } from "pateat/packages/bitwarden/src/account";
import { prepare, rawFixture, requireOk } from "./fixtures.mjs";

export const prelogin = { op: "prelogin", email: v1Email };
const identity = "https://identity.bitwarden.com";
const api = "https://api.bitwarden.com";
export const masterPasswordHash = randomBytes(32).toString("base64");

// Exercise the production encrypted rows and conditional SQL updates against a
// fresh in-memory database, including interleaving operations.
export function memory(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  return {
    transactionSync(run) {
      db.exec("SAVEPOINT change");
      try {
        const result = run();
        db.exec("RELEASE change");
        return result;
      } catch (error) {
        db.exec("ROLLBACK TO change");
        throw error;
      }
    },
    sql: {
      exec(statement, ...args) {
        const query = db.prepare(statement);
        return query.columns().length
          ? { one: () => query.get(...args), toArray: () => query.all(...args) }
          : { rowsWritten: query.run(...args).changes };
      },
    },
  };
}

/** The storage of the object with its tables. */
export function database(t) {
  const storage = memory(t);
  migrate(storage);
  return storage;
}

// One enrollment over the production store, account and WASM module. `enrollment` is
// what the owner's browser unlocks.
export async function setup(t, name, enrollment) {
  const storage = database(t);
  const key = randomBytes(32).toString("base64url");
  const store = new AccountStore(storage, key);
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
    seal(publicKey, "vault", binding(ticket, "relay-" + index), { replyKey, request });
  const submit = async (index, request) => {
    const payload = await packet(index, request);
    const response = await relay(deps, id, index, payload);
    return unsealResponse(reply.privateKey, binding(ticket, "response-" + index), response);
  };
  const unlocked = enrollment && {
    ...enrollment,
    profile: session.profile,
    metadata: { ...enrollment.metadata, connectionId },
  };
  const delivery = (changes = {}) =>
    seal(publicKey, "vault", binding(ticket, "stage"), {
      session,
      enrollment: unlocked,
      digest,
      ...changes,
    });
  const calls = [];
  // How many items each opening of the account took.
  const opened = [];
  const challenges = [];
  async function provider(url, init) {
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
        // The spent credential is gone before the request leaves.
        assert.ok(value.until > Date.now() && !value.session);
        assert.ok(form.get("refresh_token") === session.refreshToken);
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
    if (phase === "active")
      assert.ok(init.headers.Authorization === "Bearer " + value.session.accessToken);
    calls.push("sync");
    return Response.json(raw.sync);
  }
  // A test can replace what answers and what opens the account.
  const upstream = {
    fetch: provider,
    openSnapshot(text, ...args) {
      opened.push(JSON.parse(text).ciphers.length);
      return openSnapshot(text, ...args);
    },
  };
  const outside = {
    fetch: (...args) => upstream.fetch(...args),
    openSnapshot: (...args) => upstream.openSnapshot(...args),
  };
  const account = new Account(store, outside);
  const deps = { store, account, ...outside };
  const authorize = async () => {
    await submit(0, prelogin);
    await submit(1, password);
    await submit(2, sync);
  };
  const activate = async () => {
    await authorize();
    assert.equal(await finish(deps, id, await delivery()), true);
  };
  return {
    storage,
    key,
    store,
    account,
    deps,
    upstream,
    opened,
    unlocked,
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
