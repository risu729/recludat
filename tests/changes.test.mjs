import assert from "node:assert/strict";
import { createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { submit } from "../workers/sync/session.mjs";
import { changeAccount } from "../workers/vault/changes.mjs";
import { api, decrypt, folder, login, open } from "./changes.mjs";
import { Journal } from "../workers/vault/journal.mjs";
import { database } from "./registered.mjs";
import { newTicket } from "../workers/ticket.mjs";
import { compare } from "./setup.mjs";

const absent = "60000000-0000-4000-8000-000000000009";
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
      assert.equal(
        (await change("create-login", { ...login, password })).reason,
        "invalid-request",
      );
    assert.equal(raw.ciphers.length, 2);
  }));

test("A repeated call reports the first result and never sends again", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream } = await open(t, "v1", enrollment);
    const expected = await snapshot();
    const first = await change("create-login", login, expected);
    const second = await change("create-login", login, expected);
    // The client has not read the state that is current now.
    assert.deepEqual(second, { ...first, snapshot: null });
    assert.equal(upstream.requests.length, 1);
    // Another request with the retired snapshot is stale.
    const other = await change("create-folder", { name: "Other" }, expected);
    assert.equal(other.status, "refused");
    assert.equal(other.reason, "stale-snapshot");
    assert.equal(other.snapshot, null);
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
    assert.notEqual(await snapshot(), expected);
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
      for (const value of [
        "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP",
        "otpauth-migration://offline?data=example",
        "steam://example",
      ]) {
        const seed = { ...field, name: "Code", value };
        assert.equal((await change("add-field", seed)).reason, "unsupported-value");
      }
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

test("A lost creation is never denied after another client edited its result", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream, sync, id } = await open(t, "v1", enrollment);
    const { fetch } = sync.store;
    // The provider applies the change. Its answer and all later reads fail.
    const lose = () => {
      let sent = false;
      sync.store.fetch = async (url, init) => {
        if (sent) return new Response(null, { status: 503 });
        const response = await fetch(url, init);
        sent = !["GET", undefined].includes(init.method) && url.startsWith(api + "/");
        if (sent) throw new Error("Connection lost");
        return response;
      };
    };
    // Any text of the same key stands for a fresh encryption.
    const other = raw.ciphers[0].notes ?? raw.ciphers[0].name;
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    let waited = 0;
    for (const [op, args, edit] of [
      ["create-login", login, () => (raw.ciphers.at(-1).name = raw.ciphers.at(-1).login.username)],
      ["create-folder", { name: "Travel" }, () => (raw.folders.at(-1).name = other)],
      ["add-field", field, () => (raw.ciphers[0].fields.at(-1).value = other)],
      [
        "archive",
        { id },
        () => Object.assign(raw.ciphers[0], { archivedDate: null, notes: other, favorite: true }),
      ],
    ]) {
      const expected = await snapshot();
      const sent = upstream.requests.length;
      lose();
      assert.equal((await change(op, args, expected)).status, "unknown", op);
      sync.store.fetch = fetch;
      edit();
      later(t, 61_000 * ++waited);
      const result = await change(op, args, expected);
      assert.deepEqual([result.status, result.snapshot], ["conflict", null], op);
      assert.equal(upstream.requests.length, sent + 1, op);
    }
    assert.equal(raw.ciphers.length, 2);
  }));

test("A result has no snapshot if anything else changed in the meantime", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "v1", enrollment);
    const { id: second } = await change("create-login", login);
    const edits = [
      () => (raw.ciphers.find((item) => item.id === second).favorite = true),
      () => raw.folders.pop(),
      () => raw.ciphers.pop(),
    ];
    for (const [index, edit] of edits.entries()) {
      upstream.before = () => void edit();
      const result = await change(index % 2 ? "unarchive" : "archive", { id });
      assert.deepEqual([result.status, result.snapshot], ["done", null]);
    }
    upstream.before = null;
    assert.ok((await change("unarchive", { id })).snapshot);
  }));

test("Revocation during a change stores nothing and reports nothing as done", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, upstream, id, deps, sync, all } = await open(t, "v1", enrollment);
    upstream.before = () => {
      assert.ok(sync.store.revoke(sync.id));
      assert.ok(deps.store.revoke(sync.id));
      all.journal.clear();
    };
    assert.equal((await change("archive", { id })).status, "unknown");
    assert.deepEqual(await all.journal.load(sync.id), []);
    const after = await change("archive", { id }, "0".repeat(64));
    assert.deepEqual([after.status, after.reason], ["refused", "unavailable"]);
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
      assert.equal((await change(op, args)).reason, "invalid-request", op);
    const expected = await snapshot();
    for (const request of [
      { op: "trash", args: { id }, snapshot: null },
      { op: "trash", args: { id }, snapshot: expected, route: "/accounts" },
      null,
    ])
      assert.equal((await changeAccount(all, request)).reason, "invalid-request");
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

// Open a sealed item without the SDK, which hides what it does not know.
function unseal(enrollment, { key, data }) {
  const user = Uint8Array.fromBase64(enrollment.userKey);
  const { unwrap_symmetric_key: unwrap } = nodeSdk.PureCrypto;
  const { wrapped_cek, envelope } = JSON.parse(data);
  // Both are COSE structures with fixed layouts for this algorithm.
  const cose = Buffer.from(unwrap(wrapped_cek, unwrap(key, user)));
  const marker = Buffer.from("5820", "hex");
  const secret = cose.subarray(cose.indexOf(marker) + 2).subarray(0, 32);
  const bytes = Buffer.from(envelope, "base64");
  assert.equal(bytes.subarray(0, 2).toString("hex"), "8358");
  const header = bytes.subarray(1, 3 + bytes[2]);
  const rest = bytes.subarray(3 + bytes[2]);
  assert.equal(rest.subarray(0, 3).toString("hex"), "a1054c");
  assert.equal(rest[15], 0x59);
  const text = rest.subarray(18, 18 + rest.readUInt16BE(16));
  const decipher = createDecipheriv("aes-256-gcm", secret, rest.subarray(3, 15));
  decipher.setAAD(
    Buffer.concat([Buffer.from("\x83\x68Encrypt0", "latin1"), header, Buffer.of(0x40)]),
  );
  decipher.setAuthTag(text.subarray(-16));
  const padded = Buffer.concat([decipher.update(text.subarray(0, -16)), decipher.final()]);
  // The last byte counts the padding.
  return padded.subarray(0, -padded.at(-1));
}

test("Unknown content of a sealed item survives a new field", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { raw, change, detail, id } = await open(t, "v2", enrollment);
    // The same synthetic item as a newer client could write it, with
    // 2048 characters in a property that no released client reads.
    const { data } = JSON.parse(readFileSync("tests/sealed-item.json", "utf8"));
    raw.ciphers[0].data = data;
    const before = unseal(enrollment, raw.ciphers[0]);
    assert.ok(before.includes("futureProperty") && before.includes("x".repeat(2048)));
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    assert.equal((await change("add-field", field)).status, "done");
    assert.notEqual(raw.ciphers[0].data, data);
    // Nothing but one entry and the length of the list may differ.
    const after = unseal(enrollment, raw.ciphers[0]);
    const start = before.findIndex((byte, index) => byte !== after[index]);
    assert.equal(after[start], before[start] + 1);
    const tail = before.subarray(start + 1);
    const added = after.length - before.length;
    let kept = 0;
    while (kept < tail.length && tail[kept] === after[start + 1 + kept]) kept++;
    assert.ok(added > 0);
    assert.deepEqual(after.subarray(start + 1 + kept + added), tail.subarray(kept));
    assert.deepEqual((await detail(id)).fields.at(-1), {
      type: "text",
      name: "Region",
      value: "Tokyo",
    });
  }));

test("A change that fails before Sync takes it can be tried again", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, snapshot, all, source, upstream, id } = await open(t, "v1", enrollment);
    const { submit: send } = source;
    source.submit = () => {
      throw new Error("Worker stopped");
    };
    const expected = await snapshot();
    assert.equal((await change("archive", { id }, expected)).status, "unknown");
    // The account and its source generation are unchanged.
    assert.equal(await snapshot(), expected);
    source.submit = send;
    later(t, 61_000);
    const first = await change("archive", { id }, expected);
    assert.deepEqual([first.status, first.snapshot], ["not-applied", null]);
    assert.equal((await change("archive", { id }, expected)).status, "not-applied");
    assert.equal(upstream.requests.length, 0);
    assert.equal((await change("archive", { id })).status, "done");
    assert.equal(all.source, source);
  }));

test("A failure before the journal reports that nothing was sent", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, snapshot, upstream, id, sync } = await open(t, "v1", enrollment);
    const expected = await snapshot();
    const { fetch } = sync.store;
    sync.store.fetch = async () => new Response(null, { status: 503 });
    const refused = await change("archive", { id }, expected);
    assert.deepEqual([refused.status, refused.reason], ["refused", "unavailable"]);
    // After the change itself has left, the same outage leaves it unknown.
    sync.store.fetch = fetch;
    upstream.before = () => {
      sync.store.fetch = async () => new Response(null, { status: 503 });
    };
    assert.equal((await change("archive", { id })).status, "unknown");
    assert.equal(upstream.requests.length, 1);
  }));

async function emptyJournal(t) {
  let sql;
  const store = database(t, "vault", (value) => {
    sql = value;
  });
  const ticket = newTicket("cloud-us");
  await store.begin(store.status().id, ticket);
  await store.swap(await store.load(), "active", { enrollment: true });
  return {
    journal: new Journal(
      { sql, transactionSync: sql.transactionSync },
      randomBytes(32).toString("base64url"),
    ),
    store,
    id: ticket.id,
  };
}

test("The journal keeps the newest results and every open entry", async (t) => {
  const { journal, store, id } = await emptyJournal(t);
  const entry = (index, status = "done") => ({ intent: String(index), status, sentAt: 1000 });
  let entries = [entry("open", "unknown")];
  for (let index = 0; index < 250; index++)
    entries = await journal.save(store, id, [entry(index), ...entries], 1000);
  const kept = (await journal.load(id)).map(({ intent }) => intent);
  assert.equal(kept.length, 200);
  assert.deepEqual(kept.slice(0, 2), ["open", "249"]);
  assert.equal(kept.at(-1), "51");
  const day = 24 * 60 * 60 * 1000;
  assert.equal((await journal.save(store, id, entries, 1000 + day)).length, 1);
});

test("Text that the hosted provider would reject is refused before sending", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, upstream, id } = await open(t, "v1", enrollment);
    const long = "\u6771".repeat(2000);
    const field = await change("add-field", { id, name: "Region", type: "text", value: long });
    assert.deepEqual([field.status, field.reason], ["refused", "too-long"]);
    const notes = long.repeat(2);
    assert.equal((await change("create-login", { ...login, notes })).reason, "too-long");
    assert.deepEqual(upstream.requests, []);
    assert.equal(
      (await change("create-login", { ...login, notes: "a".repeat(5000) })).status,
      "done",
    );
  }));

test("A new field names each file with its own key and leaves older files alone", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "v1", enrollment);
    const [item] = raw.ciphers;
    const { name } = item;
    const user = Uint8Array.fromBase64(enrollment.userKey);
    const key = nodeSdk.PureCrypto.wrap_symmetric_key(user, user);
    const file = {
      url: "https://files.invalid/link",
      fileName: name,
      size: "16",
      sizeName: "16 B",
    };
    item.attachments = [
      { ...file, id: "with-key", key },
      { ...file, id: "without-key", key: null },
    ];
    const field = { id, name: "Region", type: "text", value: "Tokyo" };
    const result = await change("add-field", field);
    assert.equal(result.status, "done", result.reason);
    assert.deepEqual(upstream.requests[0].body.attachments2, {
      "with-key": { fileName: name, key },
    });
  }));
