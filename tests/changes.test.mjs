import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { openSnapshot, prepareChange } from "../.build/bw_client.js";
import { submit } from "../workers/sync/session.mjs";
import { readAccount } from "../workers/vault/account.mjs";
import { changeAccount } from "../workers/vault/changes.mjs";
import { Journal } from "../workers/vault/journal.mjs";
import { register } from "./account.mjs";
import { rawFixture } from "./fixtures.mjs";
import { database } from "./registered.mjs";
import { compare } from "./setup.mjs";

const api = "https://api.bitwarden.com";
const folder = "60000000-0000-4000-8000-000000000001";
const absent = "60000000-0000-4000-8000-000000000009";
const allClasses = { uppercase: true, lowercase: true, digits: true, symbols: true };
const login = {
  name: "Synthetic shop",
  username: "synthetic@example.test",
  uris: ["https://shop.example.test/login"],
  notes: null,
  folderId: null,
  password: { length: 24, ...allClasses },
};

const actions = {
  archive: (item, date) => ({ ...item, archivedDate: date }),
  unarchive: (item) => ({ ...item, archivedDate: null }),
  delete: (item, date) => ({ ...item, deletedDate: date }),
  restore: (item) => ({ ...item, deletedDate: null }),
};

// The provider's documented behavior for the fixed routes, over the same
// encrypted account that Sync reads. Every other request fails the test.
function provider(sync) {
  const state = { requests: [], before: null, answer: null, violations: [] };
  const { raw } = sync;
  const read = sync.store.fetch;
  let tick = 0;
  const date = () => new Date(Date.UTC(2026, 0, 1) + ++tick * 1000).toISOString();

  function apply(method, path, body) {
    const { ciphers, folders } = raw.sync;
    if (method === "POST" && path === "/ciphers") {
      const { encryptedFor, encryptedByKeyId: _key, ...stored } = body;
      assert.equal(encryptedFor, sync.session.userId);
      ciphers.push({
        ...rawFixture("v1").sync.ciphers[0],
        ...stored,
        id: crypto.randomUUID(),
        data: stored.data ?? null,
        creationDate: date(),
        revisionDate: date(),
      });
      return true;
    }
    if (method === "POST" && path === "/folders") {
      assert.deepEqual(Object.keys(body), ["name"]);
      folders.push({ id: crypto.randomUUID(), name: body.name, revisionDate: date() });
      return true;
    }
    if (method !== "PUT") return false;
    if (path === "/ciphers/move") {
      const found = ciphers.find(({ id }) => id === body.ids[0]);
      assert.equal(body.ids.length, 1);
      found.folderId = body.folderId;
      return true;
    }
    const [, id, action] = /^\/ciphers\/([0-9a-f-]{36})(?:\/([a-z]+))?$/u.exec(path) ?? [];
    const index = ciphers.findIndex((item) => item.id === id);
    if (index < 0) return false;
    const item = ciphers[index];
    if (action) {
      if (!Object.hasOwn(actions, action) || body !== undefined) return false;
      ciphers[index] = { ...actions[action](item, date()), revisionDate: date() };
      return true;
    }
    const { encryptedFor, encryptedByKeyId: _key, lastKnownRevisionDate, ...stored } = body;
    assert.equal(encryptedFor, sync.session.userId);
    assert.equal(lastKnownRevisionDate, item.revisionDate);
    ciphers[index] = { ...item, ...stored, data: stored.data ?? null, revisionDate: date() };
    return true;
  }

  sync.store.fetch = async (url, init) => {
    if (url === api + "/sync" || !url.startsWith(api + "/")) return read(url, init);
    const { value } = await sync.store.load();
    assert.ok(!value.ready && value.readUntil > Date.now());
    assert.equal(init.headers.Authorization, "Bearer " + value.session.accessToken);
    assert.equal(init.redirect, "manual");
    const path = url.slice(api.length);
    if (init.method === "GET") {
      const id = /^\/ciphers\/([0-9a-f-]{36})$/u.exec(path)?.[1];
      const found = raw.sync.ciphers.find((item) => item.id === id);
      return found ? Response.json(found) : new Response(null, { status: 404 });
    }
    const body = init.body === undefined ? undefined : JSON.parse(init.body);
    state.requests.push({ method: init.method, path, body });
    const response = await state.before?.(path, body);
    if (response) return response;
    if (!apply(init.method, path, body)) {
      state.violations.push(init.method + " " + path);
      return new Response(null, { status: 500 });
    }
    return state.answer ? state.answer() : new Response(null, { status: 200 });
  };
  return state;
}

async function open(t, name, enrollment) {
  const account = await register(t, name, enrollment);
  const { sync, deps } = account;
  let sql;
  database(t, "vault", (value) => {
    sql = value;
  });
  const key = randomBytes(32).toString("base64url");
  const journal = new Journal({ sql }, key);
  const upstream = provider(sync);
  // A sealed item has no separate encrypted name to borrow.
  const [{ name: label }] = sync.raw.sync.ciphers;
  if (label)
    sync.raw.sync.folders.push({
      id: folder,
      name: label,
      revisionDate: "2024-01-30T17:55:36.150Z",
    });
  const source = {
    ...deps.source,
    submit: (...args) => submit(sync.store, ...args),
  };
  const all = { ...deps, source, openSnapshot, prepareChange, journal };
  const read = (request) => readAccount(deps.store, source, openSnapshot, request);
  const snapshot = async () => (await read({ op: "items", offset: 0, snapshot: null })).snapshot;
  const change = async (op, args, expected) =>
    changeAccount(all, { op, args, snapshot: expected ?? (await snapshot()) });
  const detail = async (id) => (await read({ op: "item", id, snapshot: null, totp: false })).item;
  const { id } = sync.raw.sync.ciphers[0];
  return {
    ...account,
    all,
    upstream,
    read,
    snapshot,
    change,
    detail,
    id,
    raw: sync.raw.sync,
    source,
  };
}

function decrypt(enrollment, wrapped, text) {
  const user = Uint8Array.fromBase64(enrollment.userKey);
  const key = wrapped ? nodeSdk.PureCrypto.unwrap_symmetric_key(wrapped, user) : user;
  return nodeSdk.PureCrypto.symmetric_decrypt_string(text, key);
}

// Only a wait can turn a lost request into a definite answer.
function later(t, ms) {
  const now = Date.now();
  t.mock.method(Date, "now", () => now + ms);
}

test("A new login carries a generated password that no reply contains", (t) =>
  compare("v1", async ({ enrollment }) => {
    const account = await open(t, "v1", enrollment);
    const { raw, change, detail, upstream } = account;
    const result = await change("create-login", { ...login, folderId: folder });
    assert.equal(result.status, "done");
    assert.equal(raw.ciphers.length, 2);
    const created = raw.ciphers[1];
    assert.equal(result.id, created.id);
    assert.equal(result.snapshot, await account.snapshot());
    const item = await detail(result.id);
    assert.equal(item.name, login.name);
    assert.equal(item.username, login.username);
    assert.deepEqual(item.uris, login.uris);
    assert.equal(item.folderId, folder);
    const password = decrypt(enrollment, created.key, created.login.password);
    assert.match(password, /^[!-~]{24}$/u);
    for (const required of [/[a-z]/u, /[A-Z]/u, /\d/u, /[^A-Za-z0-9]/u])
      assert.match(password, required);
    // The private request, the reply and the detail hold ciphertext at most.
    assert.ok(!JSON.stringify([upstream.requests, result, item]).includes(password));
    assert.deepEqual(
      upstream.requests.map(({ method, path }) => method + " " + path),
      ["POST /ciphers"],
    );
  }));

test("The password policy selects exactly the requested characters", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change } = await open(t, "v1", enrollment);
    const policy = {
      length: 128,
      uppercase: false,
      lowercase: false,
      digits: true,
      symbols: false,
    };
    assert.equal((await change("create-login", { ...login, password: policy })).status, "done");
    const created = raw.ciphers.at(-1);
    assert.match(decrypt(enrollment, created.key, created.login.password), /^\d{128}$/u);
    for (const password of [
      { ...policy, digits: false },
      { ...policy, length: 7 },
      { ...policy, length: 129 },
      { ...policy, minimum: 1 },
    ])
      await assert.rejects(change("create-login", { ...login, password }));
    assert.equal(raw.ciphers.length, 2);
  }));

test("A repeated call reports the first result and never sends again", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream } = await open(t, "v1", enrollment);
    const expected = await snapshot();
    const first = await change("create-login", login, expected);
    const second = await change("create-login", login, expected);
    assert.deepEqual(second, first);
    assert.equal(upstream.requests.length, 1);
    // Another request with the retired snapshot is stale.
    const other = await change("create-folder", { name: "Other" }, expected);
    assert.equal(other.status, "refused");
    assert.equal(other.reason, "stale-snapshot");
    // A new read makes the same arguments a new, deliberate request.
    const third = await change("create-login", login);
    assert.equal(third.status, "done");
    assert.notEqual(third.id, first.id);
    assert.equal(raw.ciphers.length, 3);
  }));

test("A lost response is found again by a fresh read", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream } = await open(t, "v1", enrollment);
    upstream.answer = () => {
      throw new Error("Connection lost");
    };
    const result = await change("create-login", login);
    assert.equal(result.status, "done");
    assert.equal(result.id, raw.ciphers[1].id);
    assert.equal(upstream.requests.length, 1);
  }));

test("A request without a trace stays unknown before it counts as not applied", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream, id } = await open(t, "v1", enrollment);
    upstream.before = () => {
      throw new Error("Connection lost");
    };
    const expected = await snapshot();
    const lost = await change("archive", { id }, expected);
    assert.equal(lost.status, "unknown");
    upstream.before = null;
    // Neither the same change with a new snapshot nor another change of the
    // same item can run while the first one could still arrive.
    assert.equal((await change("archive", { id })).status, "unknown");
    const other = await change("trash", { id });
    assert.deepEqual([other.status, other.reason], ["refused", "change-pending"]);
    assert.equal(upstream.requests.length, 1);
    later(t, 61_000);
    assert.equal((await change("archive", { id }, expected)).status, "not-applied");
    assert.equal(raw.ciphers[0].archivedDate, undefined);
    assert.equal((await change("archive", { id })).status, "done");
    assert.equal(upstream.requests.length, 2);
  }));

test("A provider rejection and a contradicting acceptance are distinct", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, upstream, id } = await open(t, "v1", enrollment);
    upstream.before = () => new Response("Private provider message", { status: 400 });
    const rejected = await change("move", { id, folderId: folder });
    assert.equal(rejected.status, "not-applied");
    assert.ok(!JSON.stringify(rejected).includes("Private"));
    upstream.before = () => new Response(null, { status: 200 });
    assert.equal((await change("trash", { id })).status, "conflict");
    upstream.before = () => new Response(null, { status: 503 });
    assert.equal((await change("restore", { id })).status, "unchanged");
    assert.equal((await change("move", { id, folderId: folder })).status, "unknown");
  }));

test("Moving, archiving and the trash change one property of one item", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "v1", enrollment);
    const { revisionDate: _revision, ...original } = structuredClone(raw.ciphers[0]);
    const steps = [
      ["move", { id, folderId: folder }, { folderId: folder }],
      ["move", { id, folderId: null }, { folderId: null }],
      ["archive", { id }, null],
      ["unarchive", { id }, { archivedDate: null }],
      ["trash", { id }, null],
      ["restore", { id }, { deletedDate: null }],
    ];
    for (const [op, args, expected] of steps) {
      assert.equal((await change(op, args)).status, "done", op);
      assert.equal((await change(op, args)).status, "unchanged", op);
      if (!expected) continue;
      const { revisionDate: _, archivedDate = null, ...current } = raw.ciphers[0];
      assert.deepEqual(
        { ...current, archivedDate },
        { ...original, archivedDate: null, ...expected },
      );
    }
    assert.deepEqual(
      upstream.requests.map(({ method, path }) => method + " " + path.replace(id, "ID")),
      [
        "PUT /ciphers/move",
        "PUT /ciphers/move",
        "PUT /ciphers/ID/archive",
        "PUT /ciphers/ID/unarchive",
        "PUT /ciphers/ID/delete",
        "PUT /ciphers/ID/restore",
      ],
    );
    assert.deepEqual(upstream.violations, []);
  }));

test("Items that the owner does not own alone or has moved to the trash are refused", (t) =>
  compare("org", async ({ enrollment }) => {
    const { change, upstream, id } = await open(t, "org", enrollment);
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    for (const [op, args] of [
      ["trash", { id }],
      ["add-field", field],
      ["move", { id, folderId: null }],
    ]) {
      const result = await change(op, args);
      assert.deepEqual([result.status, result.reason], ["refused", "not-personal"]);
    }
    const missing = await change("trash", { id: absent });
    assert.equal(missing.reason, "not-found");
    assert.deepEqual(upstream.requests, []);
  }));

test("An item in the trash can only be restored, and a folder must exist", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, upstream, id, raw } = await open(t, "v1", enrollment);
    const reason = async (...args) => (await change(...args)).reason;
    assert.equal(await reason("move", { id, folderId: absent }), "folder-not-found");
    assert.equal(await reason("create-login", { ...login, folderId: absent }), "folder-not-found");
    raw.ciphers[0].deletedDate = raw.ciphers[0].revisionDate;
    assert.equal(await reason("archive", { id }), "in-trash");
    assert.equal(await reason("move", { id, folderId: folder }), "in-trash");
    assert.equal(
      await reason("add-field", { id, name: "Region", type: "text", value: "Tokyo" }),
      "in-trash",
    );
    assert.deepEqual(upstream.requests, []);
  }));

test("A new folder needs an unused name", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, read } = await open(t, "v1", enrollment);
    const result = await change("create-folder", { name: "Travel" });
    assert.equal(result.status, "done");
    assert.equal(result.id, raw.folders[1].id);
    const { items } = await read({ op: "folders", offset: 0, snapshot: null });
    assert.equal(items.find((entry) => entry.id === result.id).name, "Travel");
    const again = await change("create-folder", { name: "Travel" });
    assert.deepEqual([again.status, again.reason], ["refused", "name-in-use"]);
    assert.equal(raw.folders.length, 2);
  }));

for (const name of ["uri-totp", "uri-passkey"])
  test(`Adding a field keeps all other ciphertext: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, detail, upstream, id } = await open(t, name, enrollment);
      const before = structuredClone(raw.ciphers[0]);
      const field = { id, name: "Region", type: "text", value: "Tokyo" };
      assert.equal((await change("add-field", field)).status, "done");
      const after = raw.ciphers[0];
      for (const key of ["name", "notes", "key", "login", "favorite", "reprompt", "folderId"])
        assert.deepEqual(after[key] ?? null, before[key] ?? null, key);
      assert.deepEqual(after.fields.slice(0, -1), before.fields ?? []);
      const { fields } = await detail(id);
      assert.deepEqual(fields.at(-1), { type: "text", name: "Region", value: "Tokyo" });
      const used = await change("add-field", { ...field, value: "Osaka" });
      assert.deepEqual([used.status, used.reason], ["refused", "name-in-use"]);
      const flag = { id, name: "Verified", type: "boolean", value: "true" };
      assert.equal((await change("add-field", flag)).status, "done");
      assert.equal((await detail(id)).fields.at(-1).value, true);
      const seed = { ...field, name: "Code", value: "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP" };
      assert.equal((await change("add-field", seed)).reason, "unsupported-value");
      assert.equal(upstream.requests.length, 2);
    }));

test("Sync refuses an update that would drop a property it does not know", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id, sync } = await open(t, "v1", enrollment);
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    raw.ciphers[0].login.httpAuthenticationEnabled = true;
    raw.ciphers[0].data = null;
    assert.equal((await change("add-field", field)).status, "done");
    assert.equal(upstream.requests[0].body.login.httpAuthenticationEnabled, true);
    for (const add of [
      (item) => (item.futureProperty = "value"),
      (item) => (item.login.futureProperty = false),
      (item) => (item.fields[0].futureProperty = 1),
    ]) {
      const saved = structuredClone(raw.ciphers[0]);
      add(raw.ciphers[0]);
      const result = await change("add-field", { ...field, name: "Other" });
      assert.deepEqual([result.status, result.reason], ["refused", "unsupported-item"]);
      // Moving does not replace the item, so it stays possible.
      raw.ciphers[0] = saved;
    }
    assert.equal(upstream.requests.length, 1);
    assert.ok((await sync.store.load()).value.readUntil === 0);
  }));

test("Sync compares the item again right before it sends a change", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id, sync } = await open(t, "v1", enrollment);
    const fetch = sync.store.fetch;
    sync.store.fetch = async (url, init) => {
      // Another client files the item after the snapshot was read. Moving
      // leaves the provider's revision date as it was.
      if (url === api + "/ciphers/" + id && init.method === "GET") raw.ciphers[0].folderId = folder;
      return fetch(url, init);
    };
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    const result = await change("add-field", field);
    assert.deepEqual([result.status, result.reason], ["refused", "changed"]);
    assert.equal(raw.ciphers[0].folderId, folder);
    assert.deepEqual(upstream.requests, []);
    sync.store.fetch = fetch;
    assert.equal((await change("add-field", field)).status, "done");
    assert.equal(raw.ciphers[0].folderId, folder);
  }));

test("Another edit during a change is reported as a conflict", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "v1", enrollment);
    upstream.before = () => {
      raw.ciphers[0].favorite = true;
    };
    assert.equal((await change("archive", { id })).status, "conflict");
    assert.ok(raw.ciphers[0].archivedDate);
  }));

test("Revocation during a change stores nothing and reports nothing as done", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, upstream, id, deps, sync, all } = await open(t, "v1", enrollment);
    upstream.before = () => {
      assert.ok(sync.store.revoke(sync.id));
      assert.ok(deps.store.revoke(sync.id));
      all.journal.clear();
    };
    await assert.rejects(change("archive", { id }));
    assert.deepEqual(await all.journal.load(sync.id), []);
    await assert.rejects(change("archive", { id }, "0".repeat(64)));
    assert.equal(upstream.requests.length, 1);
  }));

test("Vault rejects requests outside the typed operations", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, snapshot, all, upstream, id } = await open(t, "v1", enrollment);
    for (const [op, args] of [
      ["update", { id }],
      ["delete", { id }],
      ["__proto__", {}],
      ["trash", { id, permanent: true }],
      ["trash", { id: id + "/delete" }],
      ["trash", { id: [id] }],
      ["create-folder", { name: "" }],
      ["create-folder", { name: "\ud800" }],
      ["create-login", { ...login, uris: ["javascript:alert(1)"] }],
      ["create-login", { ...login, uris: ["https://user@example.test/"] }],
      ["create-login", { ...login, uris: ["otpauth://totp/demo?secret=ignored"] }],
      ["create-login", { ...login, password: login.name }],
      ["add-field", { id, name: "Region", type: "hidden", value: "Tokyo" }],
      ["add-field", { id, name: "Region", type: "boolean", value: "yes" }],
    ])
      await assert.rejects(change(op, args), undefined, op);
    const expected = await snapshot();
    await assert.rejects(changeAccount(all, { op: "trash", args: { id }, snapshot: null }));
    await assert.rejects(
      changeAccount(all, { op: "trash", args: { id }, snapshot: expected, route: "/accounts" }),
    );
    assert.deepEqual(upstream.requests, []);
  }));

test("Sync sends only its fixed routes for the state that Vault has read", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { snapshot, sync, upstream, id } = await open(t, "v1", enrollment);
    await snapshot();
    const { value } = await sync.store.load();
    const base = "0".repeat(64);
    const send = (change, digest = value.digest, sourceId = value.sourceId) =>
      submit(sync.store, sync.id, digest, sourceId, change);
    assert.equal(await send({ op: "trash", id, base }, "1".repeat(64)), "refused");
    assert.equal(
      await send({ op: "trash", id, base }, value.digest, crypto.randomUUID()),
      "refused",
    );
    assert.deepEqual((await sync.store.load()).value, value);
    for (const change of [
      { op: "delete", id, base },
      { op: "purge" },
      { op: "trash", id: "../accounts", base },
      { op: "trash", id: id + "/delete", base },
      { op: "trash", id, base, path: "/ciphers/purge" },
      { op: "move", id, base, folderId: "../../sends" },
      { op: "create-folder", body: { name: "2.x", id } },
      { op: "create-login", body: { type: 1, organizationId: id } },
      { op: "update", id, base, body: { type: 1, organizationId: id } },
      { op: "update", id, base, body: { type: 1, encryptedFor: id } },
      null,
    ]) {
      const { value: current } = await sync.store.load();
      if (!current.ready) await snapshot();
      const { value: fresh } = await sync.store.load();
      assert.equal(await send(change, fresh.digest, fresh.sourceId), "refused");
    }
    assert.deepEqual(upstream.requests, []);
  }));

test("An account with sealed items keeps their format", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { raw, change, detail, id, upstream } = await open(t, "v2", enrollment);
    const [sealed] = structuredClone(raw.ciphers);
    assert.ok(sealed.data && !sealed.name);
    const before = await detail(id);
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    const result = await change("add-field", field);
    assert.equal(result.status, "done");
    const [after] = raw.ciphers;
    assert.notEqual(after.data, sealed.data);
    assert.ok(!after.name && !after.login && !after.fields);
    const { fields, revisionDate: _revision, ...rest } = await detail(id);
    const { fields: old, revisionDate: _old, ...same } = before;
    assert.deepEqual(rest, same);
    assert.deepEqual(fields, [...old, { type: "text", name: "Region", value: "Tokyo" }]);
    const created = await change("create-login", login);
    assert.equal(created.status, "done");
    assert.equal((await detail(created.id)).username, login.username);
    assert.equal(upstream.requests.length, 2);
  }));
