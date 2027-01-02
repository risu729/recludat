import assert from "node:assert/strict";
import { createDecipheriv, createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as v from "valibot";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { cipherDto } from "../packages/provider/src/account-response.ts";
import { contentOf, digestOf, foldersOf } from "../workers/cipher.mjs";
import { changeRequest } from "../workers/requests.mjs";
import { changeAccount, intentOf } from "../workers/vault/changes.mjs";
import { api, decrypt, folder, login, open } from "./changes.mjs";
import { Journal } from "../workers/vault/journal.mjs";
import { AccountStore } from "../workers/state.mjs";
import { database } from "./registered.mjs";
import { newTicket } from "../workers/ticket.mjs";
import { readTool } from "../workers/mcp/read.mjs";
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
    assert.deepEqual(
      item.uris,
      login.uris.map((uri) => ({ uri, match: null })),
    );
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

test("The journal finds a change that an earlier release sent", async () => {
  const known = [
    "create-login",
    ["name", "A"],
    ["username", null],
    ["uris", ["https://a.example.test/"]],
    ["notes", null],
    ["folderId", null],
    [
      "password",
      [
        ["digits", true],
        ["length", 20],
        ["lowercase", true],
        ["symbols", false],
        ["uppercase", true],
      ],
    ],
  ];
  const classes = { uppercase: true, lowercase: true, digits: true, symbols: false };
  const args = {
    password: { length: 20, ...classes },
    folderId: null,
    notes: null,
    uris: ["https://a.example.test/"],
    username: null,
    name: "A",
  };
  const request = v.parse(changeRequest, { args, snapshot: "0".repeat(64), op: "create-login" });
  const hash = createHash("sha256").update(JSON.stringify(known)).digest("hex");
  assert.equal(await intentOf(request), hash);
});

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
      // The provider sets the favorite and the folder together.
      ["favorite", { id, favorite: true }, { folderId: folder, favorite: true }],
      ["favorite", { id, favorite: false }, { folderId: folder }],
      ["move", { id, folderId: null }, { folderId: null }],
      ["favorite", { id, favorite: true }, { folderId: null, favorite: true }],
      ["favorite", { id, favorite: false }, { folderId: null }],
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
        "PUT /ciphers/ID/partial",
        "PUT /ciphers/ID/partial",
        "PUT /ciphers/move",
        "PUT /ciphers/ID/partial",
        "PUT /ciphers/ID/partial",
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
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
    for (const [op, args] of [
      ["trash", { id }],
      ["add-field", field],
      ["move", { id, folderId: null }],
      ["favorite", { id, favorite: true }],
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
    assert.equal(await reason("favorite", { id, favorite: true }), "in-trash");
    const note = { name: "Note", notes: "Text", folderId: absent };
    assert.equal(await reason("create-note", note), "folder-not-found");
    assert.equal(
      await reason("add-field", {
        id,
        name: "Region",
        type: "text",
        value: "Tokyo",
        generate: null,
      }),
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

test("A renamed folder keeps its items and its earlier name", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, read, upstream, versions } = await open(t, "v1", enrollment);
    const travel = await change("create-folder", { name: "Travel" });
    const nested = await change("create-folder", { name: "Travel/Japan" });
    const [item] = raw.ciphers;
    assert.equal((await change("move", { id: item.id, folderId: travel.id })).status, "done");
    const before = structuredClone(raw);
    const rename = (id, name) => change("rename-folder", { id, name });
    const taken = await rename(travel.id, "Travel/Japan");
    assert.deepEqual([taken.status, taken.reason], ["refused", "name-in-use"]);
    assert.equal((await rename(travel.id, "Travel")).status, "unchanged");
    assert.equal((await rename(absent, "Trips")).reason, "folder-not-found");
    assert.equal((await rename(item.id, "Trips")).reason, "folder-not-found");
    assert.equal(versions.count(), 0);
    const sent = upstream.requests.length;
    const result = await rename(travel.id, "Trips");
    assert.deepEqual([result.status, result.id], ["done", travel.id]);
    assert.equal(upstream.requests.length, sent + 1);
    // Only the one name changed, and it left Vault as ciphertext.
    assert.ok(!JSON.stringify(upstream.requests).includes("Trips"));
    assert.deepEqual(raw.ciphers, before.ciphers);
    const others = ({ id }) => id !== travel.id;
    assert.deepEqual(raw.folders.filter(others), before.folders.filter(others));
    const names = async () =>
      (await readTool("list_folders", {}, read)).folders.map(({ name }) => name);
    assert.ok((await names()).includes("Trips") && (await names()).includes("Travel/Japan"));
    const history = async (id) => (await readTool("list_item_history", { id }, read)).versions;
    const [version] = await history(travel.id);
    assert.deepEqual(
      [version.operation, version.written],
      ["set", [{ field: "name", withheld: false, oldValue: "Travel" }]],
    );
    assert.deepEqual(await history(nested.id), []);
    // The earlier name brings the folder back.
    assert.equal((await rename(travel.id, version.written[0].oldValue)).status, "done");
    assert.ok((await names()).includes("Travel"));
    assert.equal((await history(travel.id)).length, 2);
    assert.deepEqual(upstream.violations, []);
  }));

test("A folder that another client has just renamed is left alone", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, sync, upstream, versions } = await open(t, "v1", enrollment);
    const { id } = await change("create-folder", { name: "Travel" });
    // Any other texts of the same key stand for the other client's names.
    const [{ name, login: own }] = raw.ciphers;
    const { fetch } = sync.upstream;
    const edit = (text) => (raw.folders.at(-1).name = text);
    sync.upstream.fetch = async (url, init) => {
      if (url === api + "/folders/" + id && init.method === "GET") edit(name);
      return fetch(url, init);
    };
    const result = await change("rename-folder", { id, name: "Trips" });
    assert.deepEqual([result.status, result.reason], ["refused", "changed"]);
    sync.upstream.fetch = fetch;
    assert.equal(upstream.requests.length, 1);
    assert.equal(versions.count(), 0);
    // A name that arrived after Recludat's own replaces it.
    upstream.answer = () => {
      edit(own.username);
      return new Response(null, { status: 200 });
    };
    assert.equal((await change("rename-folder", { id, name: "Trips" })).status, "conflict");
    assert.equal(raw.folders.at(-1).name, own.username);
    // The earlier name is still in the kept copy.
    assert.equal(versions.count(), 1);
  }));

test("A rename that never happened keeps no earlier name", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream, versions } = await open(t, "v1", enrollment);
    const { id } = await change("create-folder", { name: "Travel" });
    const args = { id, name: "Trips" };
    upstream.before = () => new Response(null, { status: 400 });
    assert.equal((await change("rename-folder", args)).status, "not-applied");
    assert.equal(versions.count(), 0);
    upstream.before = () => {
      throw new Error("Connection lost");
    };
    const expected = await snapshot();
    assert.equal((await change("rename-folder", args, expected)).status, "unknown");
    assert.equal(versions.count(), 1);
    // It could still arrive and take the name.
    const sent = upstream.requests.length;
    for (const [op, other] of [
      ["create-folder", { name: "Trips" }],
      ["rename-folder", { id: folder, name: "Trips" }],
    ])
      assert.equal((await change(op, other)).reason, "change-pending");
    assert.equal(upstream.requests.length, sent);
    // Changes without a folder name go on.
    upstream.before = null;
    const item = { id: raw.ciphers[0].id };
    assert.equal((await change("archive", item)).status, "done");
    later(t, 61_000);
    assert.equal((await change("rename-folder", args, expected)).status, "not-applied");
    assert.equal(versions.count(), 0);
    assert.equal((await change("rename-folder", args)).status, "done");
    // A folder that may still appear blocks a rename as well.
    upstream.before = () => {
      throw new Error("Connection lost");
    };
    assert.equal((await change("create-folder", { name: "Later" })).status, "unknown");
    assert.equal((await change("rename-folder", { id, name: "Later" })).reason, "change-pending");
  }));

test("Only the folder that was read is renamed, and only with a copy", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, send, upstream } = await open(t, "v1", enrollment);
    const base = digestOf(raw.folders[0]);
    const body = { name: raw.ciphers[0].name };
    const valid = { op: "rename-folder", id: folder, base, body };
    const copies = [];
    const keep = async (_user, record) => copies.push(record);
    assert.equal(await send(valid), "refused");
    for (const change of [
      { ...valid, id: "../ciphers" },
      { ...valid, extra: true },
      { ...valid, body: { ...body, id: folder } },
    ])
      assert.equal(await send(change, keep), "refused");
    assert.equal(await send({ ...valid, base: "0".repeat(64) }, keep), "changed");
    assert.deepEqual([copies, upstream.requests], [[], []]);
    const before = structuredClone(raw.folders[0]);
    assert.equal(await send(valid, keep), "accepted");
    assert.deepEqual(copies, [before]);
    assert.equal(raw.folders[0].name, body.name);
  }));

test("Only an empty folder can be deleted", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, read, sync, upstream, versions } = await open(t, "v1", enrollment);
    const [item] = raw.ciphers;
    const { id } = await change("create-folder", { name: "Travel" });
    let reads = 0;
    const { fetch } = sync.upstream;
    sync.upstream.fetch = async (url, init) => {
      if (url === api + "/sync") reads += 1;
      return fetch(url, init);
    };
    const remove = async (target = id) => {
      reads = 0;
      const { status, reason } = await change("delete-folder", { id: target });
      return [status, reason];
    };
    assert.deepEqual(await remove(absent), ["refused", "folder-not-found"]);
    assert.deepEqual(await remove(item.id), ["refused", "folder-not-found"]);
    const sent = upstream.requests.length;
    const occupied = ["refused", "folder-not-empty"];
    const date = "2024-01-30T17:55:36.150Z";
    const states = { archivedDate: null, deletedDate: null };
    for (const state of [{}, { archivedDate: date }, { deletedDate: date }]) {
      Object.assign(item, { ...states, ...state, folderId: id });
      assert.deepEqual(await remove(), occupied);
      // The read for the snapshot and Vault's own. Sync was not asked.
      assert.equal(reads, 2);
    }
    Object.assign(item, { ...states, folderId: null });
    // Vault gets only the ID of an item of an unknown type. Sync sees its folder.
    const other = { id: crypto.randomUUID(), type: 99, folderId: id.toUpperCase() };
    raw.ciphers.push(other);
    assert.deepEqual(await remove(), occupied);
    assert.equal(reads, 3);
    other.folderId = null;
    assert.equal(upstream.requests.length, sent);
    // Bitwarden's apps show this one inside the folder.
    const nested = await change("create-folder", { name: "Travel/Japan" });
    const sibling = await change("create-folder", { name: "Travel 2" });
    assert.deepEqual(await remove(), occupied);
    assert.deepEqual(await remove(nested.id), ["done", null]);
    // They also ignore slashes at both ends of a name.
    const slashed = await change("create-folder", { name: "/Travel/Japan/" });
    assert.deepEqual(await remove(), occupied);
    assert.deepEqual(await remove(slashed.id), ["done", null]);
    const before = structuredClone(raw);
    assert.deepEqual(await remove(), ["done", null]);
    assert.deepEqual(upstream.requests.at(-1), {
      method: "DELETE",
      path: "/folders/" + id,
      body: undefined,
    });
    assert.deepEqual(raw.ciphers, before.ciphers);
    assert.deepEqual(
      raw.folders,
      before.folders.filter((entry) => entry.id !== id),
    );
    const { items } = await read({ op: "folders", offset: 0, snapshot: null });
    assert.deepEqual(items.map((entry) => entry.id).toSorted(), [folder, sibling.id].toSorted());
    assert.deepEqual(await remove(), ["refused", "folder-not-found"]);
    assert.equal(versions.count(), 0);
    assert.deepEqual(upstream.violations, []);
  }));

test("A folder that another client uses just before its deletion stays", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, sync, upstream } = await open(t, "v1", enrollment);
    const { id } = await change("create-folder", { name: "Travel" });
    const [item] = raw.ciphers;
    const { fetch } = sync.upstream;
    const attempt = async (edit) => {
      let reads = 0;
      sync.upstream.fetch = async (url, init) => {
        // The read of the test, the one of the call, then the last look.
        if (url === api + "/sync" && ++reads === 3) edit();
        return fetch(url, init);
      };
      const { status, reason } = await change("delete-folder", { id });
      sync.upstream.fetch = fetch;
      return [status, reason];
    };
    const sent = upstream.requests.length;
    const filled = await attempt(() => (item.folderId = id));
    assert.deepEqual(filled, ["refused", "folder-not-empty"]);
    item.folderId = null;
    // Any other text of the same key stands for the other client's name.
    const renamed = await attempt(() => (raw.folders.at(-1).name = item.name));
    assert.deepEqual(renamed, ["refused", "changed"]);
    // Only Vault could read whether this one is nested below the folder.
    const added = await attempt(() => raw.folders.push({ ...raw.folders[0], id: absent }));
    assert.deepEqual(added, ["refused", "changed"]);
    raw.folders.pop();
    const removed = await attempt(() => raw.folders.pop());
    assert.deepEqual(removed, ["refused", "changed"]);
    assert.equal(upstream.requests.length, sent);
  }));

test("A lost folder deletion is settled by a fresh read and never sent again", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream, read } = await open(t, "v1", enrollment);
    const { id } = await change("create-folder", { name: "Travel" });
    const args = { id };
    upstream.before = () => new Response(null, { status: 400 });
    assert.equal((await change("delete-folder", args)).status, "not-applied");
    upstream.before = () => {
      throw new Error("Connection lost");
    };
    const expected = await snapshot();
    assert.equal((await change("delete-folder", args, expected)).status, "unknown");
    const sent = upstream.requests.length;
    const rename = { id, name: "Trips" };
    assert.equal((await change("rename-folder", rename)).reason, "change-pending");
    // It could still arrive after an item was put into the folder.
    for (const [op, other] of [
      ["move", { id: raw.ciphers[0].id, folderId: id }],
      ["create-login", { ...login, folderId: id }],
      ["create-note", { name: "Note", notes: "Text", folderId: id }],
    ])
      assert.equal((await change(op, other)).reason, "change-pending", op);
    assert.equal(upstream.requests.length, sent);
    later(t, 61_000);
    assert.equal((await change("delete-folder", args, expected)).status, "not-applied");
    assert.equal(upstream.requests.length, sent);
    // The provider deletes the folder, and its answer never arrives.
    upstream.before = null;
    upstream.answer = () => new Response(null, { status: 502 });
    const again = await snapshot();
    assert.equal((await change("delete-folder", args, again)).status, "done");
    assert.ok(!raw.folders.some((entry) => entry.id === id));
    assert.equal((await change("delete-folder", args, again)).status, "done");
    assert.equal(upstream.requests.length, sent + 1);
    const { changes } = await readTool("list_changes", { id }, read);
    // Another client could have deleted it too.
    assert.deepEqual(
      [changes[0].operation, changes[0].status, changes[0].changedBy],
      ["delete-folder", "done", "unknown"],
    );
  }));

test("A folder stays while an item can still arrive in it", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream } = await open(t, "v1", enrollment);
    const [item] = raw.ciphers;
    for (const [op, args] of [
      ["move", { id: item.id, folderId: folder }],
      ["create-login", { ...login, folderId: folder }],
      ["create-note", { name: "Note", notes: "Text", folderId: folder }],
    ]) {
      const { id } = await change("create-folder", { name: "Travel" });
      upstream.before = () => {
        throw new Error("Connection lost");
      };
      assert.equal((await change(op, { ...args, folderId: id })).status, "unknown");
      const sent = upstream.requests.length;
      const { status, reason } = await change("delete-folder", { id });
      assert.deepEqual([status, reason], ["refused", "change-pending"], op);
      assert.equal(upstream.requests.length, sent);
      upstream.before = null;
      // Another folder can be deleted meanwhile.
      const other = await change("rename-folder", { id, name: "Used " + op });
      assert.equal(other.status, "done");
    }
    assert.equal((await change("delete-folder", { id: folder })).status, "done");
  }));

test("An earlier folder name that cannot be opened is withheld", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { read, raw, versions, change, opened } = await open(t, "v1", enrollment);
    const { userId } = enrollment.metadata;
    const [{ name }] = (await readTool("list_folders", {}, read)).folders;
    assert.equal((await change("rename-folder", { id: folder, name: "Trips" })).status, "done");
    // The name as it was before the account got another key.
    const foreign = nodeSdk.PureCrypto.symmetric_encrypt_string("Travel", randomBytes(64));
    const record = { ...raw.folders[0], name: foreign };
    await versions.save({
      id: crypto.randomUUID(),
      userId,
      itemId: folder,
      item: record,
      op: "rename-folder",
      written: [{ field: "name", name: null }],
    });
    const before = opened.length;
    const page = await readTool("list_item_history", { id: folder }, read);
    assert.deepEqual(
      page.versions.map((version) => [version.readable, version.written]),
      [
        [false, [{ field: "name", withheld: true }]],
        [true, [{ field: "name", oldValue: name, withheld: false }]],
      ],
    );
    assert.equal(opened.length, before + 1);
  }));

test("A favorite set during another client's edit is a conflict", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id, send } = await open(t, "v1", enrollment);
    const other = raw.ciphers[0].name;
    // The server's older second copy of the content would contradict the edit.
    raw.ciphers[0].data = null;
    for (const edit of [{ notes: other }, { folderId: folder }]) {
      upstream.answer = () => {
        Object.assign(raw.ciphers[0], edit);
        return new Response(null, { status: 200 });
      };
      const favorite = !raw.ciphers[0].favorite;
      assert.equal((await change("favorite", { id, favorite })).status, "conflict");
    }
    // The folder that is sent along must be the one that the item has.
    const base = contentOf(cipherDto(raw.ciphers[0], 1, id));
    const wrong = { op: "favorite", id, base, favorite: true, folderId: null };
    const sent = upstream.requests.length;
    assert.equal(await send(wrong), "refused");
    assert.equal(upstream.requests.length, sent);
  }));

for (const name of ["v1", "v2"])
  test(`A new note holds the given text and no login: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, detail, upstream } = await open(t, name, enrollment);
      const notes = "Printer: hold the button for\nfive seconds.";
      const args = { name: "Printer", notes, folderId: null };
      const result = await change("create-note", args);
      assert.equal(result.status, "done");
      const created = raw.ciphers.at(-1);
      assert.deepEqual([created.id, created.type, created.login], [result.id, 2, null]);
      assert.equal(Boolean(created.data), name === "v2");
      const item = await detail(result.id);
      assert.deepEqual([item.type, item.name, item.notes], [2, "Printer", notes]);
      assert.ok(!JSON.stringify(upstream.requests).includes("Printer"));
      // The provider's limit applies to the encrypted text.
      const long = await change("create-note", { ...args, notes: "\u6771".repeat(5000) });
      if (name === "v1") assert.deepEqual([long.status, long.reason], ["refused", "too-long"]);
    }));

for (const name of ["v1", "v2"])
  test(`A new card or identity holds the given properties: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, detail, upstream } = await open(t, name, enrollment);
      const args = { name: "Synthetic item", notes: null, folderId: null };
      const card = {
        cardholderName: "Synthetic Person",
        brand: "Visa",
        number: "4111111111111111",
        expMonth: "4",
        expYear: "2031",
        code: "987",
      };
      const identity = { firstName: "Synthetic", city: "Tokyo", passportNumber: "TK0000000" };
      for (const [type, kind, values] of [
        [3, "card", card],
        [4, "identity", identity],
      ]) {
        const result = await change("create-item", { ...args, content: { [kind]: values } });
        assert.equal(result.status, "done");
        const created = raw.ciphers.at(-1);
        assert.deepEqual([created.id, created.type, created.login], [result.id, type, null]);
        assert.equal(Boolean(created.data), name === "v2");
        if (name === "v1")
          for (const [key, value] of Object.entries(values))
            assert.equal(decrypt(enrollment, created.key, created[kind][key]), value, key);
        const item = await detail(result.id);
        assert.deepEqual([item.type, item.name], [type, args.name]);
        const { number: _number, code: _code, ...shown } = values;
        for (const [key, value] of Object.entries(shown)) assert.equal(item[kind][key], value, key);
        const sent = JSON.stringify([upstream.requests, result]);
        for (const value of Object.values(values).filter((text) => text.length > 4))
          assert.ok(!sent.includes(value));
        if (type === 3) {
          assert.deepEqual(item.cardNumber, { first6: "411111", last4: "1111" });
          assert.ok(!JSON.stringify(item).includes(card.number));
        }
      }
      const count = upstream.requests.length;
      for (const wrong of [{ expMonth: "04" }, { expMonth: "13" }, { expYear: "31" }]) {
        const result = await change("create-item", { ...args, content: { card: wrong } });
        assert.deepEqual([result.status, result.reason], ["refused", "unsupported-value"]);
      }
      const lost = { ...args, folderId: absent, content: { card } };
      assert.equal((await change("create-item", lost)).reason, "folder-not-found");
      assert.equal(upstream.requests.length, count);
    }));

for (const name of ["uri-totp", "v2"])
  test(`A new hidden field shows its value to nobody: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, detail, read, upstream, id } = await open(t, name, enrollment);
      const before = (await detail(id)).fields;
      const value = "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP";
      const field = { id, name: "Recovery", type: "hidden", value, generate: null };
      const result = await change("add-field", field);
      assert.equal(result.status, "done");
      if (name !== "v2") {
        const [{ key, fields }] = raw.ciphers;
        assert.equal(fields.at(-1).type, 1);
        assert.equal(decrypt(enrollment, key, fields.at(-1).value), value);
      }
      const { fields } = await detail(id);
      const characters = ["lowercase", "uppercase", "digits", "symbols"];
      const hidden = { length: value.length, characters };
      assert.deepEqual(fields, [...before, { type: "hidden", name: "Recovery", hidden }]);
      assert.ok(!JSON.stringify([fields, result, upstream.requests]).includes("JBSWY3DPEHPK3PXP"));
      const again = await change("add-field", { ...field, type: "text", value: "Open" });
      assert.deepEqual([again.status, again.reason], ["refused", "name-in-use"]);
      // It is an ordinary hidden field, which can be replaced later.
      const values = [{ field: "custom", name: "Recovery", value: "Next", generate: null }];
      const replace = (overwrite) => change("set-values", { id, values, overwrite });
      assert.equal((await replace(false)).reason, "not-empty");
      assert.equal((await replace(true)).status, "done");
      const results = [
        await readTool("get_item", { id }, read),
        await readTool("search_items", {}, read),
        await readTool("search_items", { query: "Next" }, read),
        await readTool("list_changes", {}, read),
        await readTool("list_item_history", { id }, read),
      ];
      assert.ok(!/JBSWY3DPEHPK3PXP|Next/u.test(JSON.stringify(results)));
      assert.deepEqual(results[2].items, []);
    }));

test("A new card with a lost answer is found again and never sent twice", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, snapshot, upstream } = await open(t, "v1", enrollment);
    upstream.answer = () => {
      throw new Error("Connection lost");
    };
    const args = { name: "Card", notes: null, folderId: null };
    const expected = await snapshot();
    const card = { number: "4111111111111111", code: "987" };
    const first = await change("create-item", { ...args, content: { card } }, expected);
    assert.deepEqual([first.status, first.id], ["done", raw.ciphers.at(-1).id]);
    // The order of the properties has no meaning.
    const same = { code: card.code, number: card.number };
    const again = await change("create-item", { content: { card: same }, ...args }, expected);
    assert.deepEqual([again.status, again.id], ["done", first.id]);
    assert.equal(upstream.requests.length, 1);
  }));

for (const name of ["uri-totp", "uri-passkey"])
  test(`Adding a field keeps all other ciphertext: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, detail, upstream, id } = await open(t, name, enrollment);
      const before = structuredClone(raw.ciphers[0]);
      const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
      assert.equal((await change("add-field", field)).status, "done");
      const after = raw.ciphers[0];
      for (const key of ["name", "notes", "key", "login", "favorite", "reprompt", "folderId"])
        assert.deepEqual(after[key] ?? null, before[key] ?? null, key);
      assert.deepEqual(after.fields.slice(0, -1), before.fields ?? []);
      const { fields } = await detail(id);
      assert.deepEqual(fields.at(-1), { type: "text", name: "Region", value: "Tokyo" });
      const used = await change("add-field", { ...field, value: "Osaka" });
      assert.deepEqual([used.status, used.reason], ["refused", "name-in-use"]);
      const flag = { id, name: "Verified", type: "boolean", value: "true", generate: null };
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
      // A mistake in a release to a Worker would show only once it signs in.
      const worker = "vpass";
      const mark = { ...field, name: "recludat", value: worker + "+username" };
      for (const wrong of [
        { value: worker },
        { value: "0123456789abcdef0123456789abcdef+username" },
        { value: "" },
        { type: "hidden" },
        { type: "boolean", value: "true" },
      ]) {
        const result = await change("add-field", { ...mark, ...wrong });
        assert.deepEqual([result.status, result.reason], ["refused", "unsupported-value"]);
      }
      assert.equal(upstream.requests.length, 2);
      assert.equal((await change("add-field", mark)).status, "done");
      assert.equal((await detail(id)).fields.at(-1).value, mark.value);
      // Other names are ordinary fields.
      const other = { ...field, name: "Recludat", value: worker };
      assert.equal((await change("add-field", other)).status, "done");
    }));

test("An update that would drop an unknown property is refused", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "v1", enrollment);
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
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
  }));

test("The item is compared again right before a change is sent", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { raw, change, upstream, id, sync } = await open(t, "v1", enrollment);
    const fetch = sync.upstream.fetch;
    sync.upstream.fetch = async (url, init) => {
      // Another client files the item after the snapshot was read. Moving
      // leaves the provider's revision date as it was.
      if (url === api + "/ciphers/" + id && init.method === "GET") raw.ciphers[0].folderId = folder;
      return fetch(url, init);
    };
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
    const result = await change("add-field", field);
    assert.deepEqual([result.status, result.reason], ["refused", "changed"]);
    assert.equal(raw.ciphers[0].folderId, folder);
    assert.deepEqual(upstream.requests, []);
    sync.upstream.fetch = fetch;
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
    const { fetch } = sync.upstream;
    // The provider applies the change. Its answer and all later reads fail.
    const lose = () => {
      let sent = false;
      sync.upstream.fetch = async (url, init) => {
        if (sent) return new Response(null, { status: 503 });
        const response = await fetch(url, init);
        sent = !["GET", undefined].includes(init.method) && url.startsWith(api + "/");
        if (sent) throw new Error("Connection lost");
        return response;
      };
    };
    // Any text of the same key stands for a fresh encryption.
    const other = raw.ciphers[0].notes ?? raw.ciphers[0].name;
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
    let waited = 0;
    for (const [op, args, edit] of [
      ["create-login", login, () => (raw.ciphers.at(-1).name = raw.ciphers.at(-1).login.username)],
      ["create-folder", { name: "Travel" }, () => (raw.folders.at(-1).name = other)],
      ["rename-folder", { id: folder, name: "Trips" }, () => (raw.folders[0].name = other)],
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
      sync.upstream.fetch = fetch;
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
      assert.ok(deps.account.revoke(sync.id));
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
      ["rename-folder", { id, name: "" }],
      ["rename-folder", { id: id + "/x", name: "Trips" }],
      ["favorite", { id, favorite: "true" }],
      ["favorite", { id, favorite: true, folderId: folder }],
      ["create-note", { name: "Note", notes: "", folderId: null }],
      ["create-folder", { name: "\ud800" }],
      ["create-login", { ...login, uris: ["javascript:alert(1)"] }],
      ["create-login", { ...login, uris: ["https://user@example.test/"] }],
      ["create-login", { ...login, uris: ["otpauth://totp/demo?secret=ignored"] }],
      ["create-login", { ...login, password: login.name }],
      ...[
        {},
        { card: {} },
        { card: { number: "" } },
        { card: { number: null } },
        { card: { city: "Tokyo" } },
        { card: { number: "1" }, identity: { city: "Tokyo" } },
        { login: { username: "chosen" } },
        { sshKey: "" },
        { sshKey: null },
        { sshKey: { publicKey: "1" } },
        { bankAccount: {} },
      ].map((content) => ["create-item", { name: "A", notes: null, folderId: null, content }]),
      ["add-field", { id, name: "Region", type: "linked", value: "Tokyo", generate: null }],
      ["add-field", { id, name: "Region", type: "boolean", value: "yes", generate: null }],
      ...[
        { type: "hidden", value: null, generate: null },
        { type: "hidden", value: "Tokyo", generate: login.password },
        { type: "hidden", value: null, generate: { ...login.password, length: 3 } },
        { type: "text", value: null, generate: login.password },
      ].map((field) => ["add-field", { id, name: "Region", ...field }]),
      ...[
        ["username", null, login.password],
        ["password", null, { ...login.password, length: 7 }],
        ["custom", "Pin", { ...login.password, length: 3 }],
      ].map(([field, name, generate]) => [
        "set-values",
        { id, values: [{ field, name, value: null, generate }], overwrite: true },
      ]),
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

test("Only fixed routes are sent, and only for the state that was just read", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { deps, send, upstream, id } = await open(t, "v1", enrollment);
    const base = "0".repeat(64);
    const { account } = deps;
    const earlier = await account.use((state) => state);
    const late = (access) => access.submit(earlier, { op: "trash", id, base });
    assert.equal(await send({ op: "trash", id, base }), "changed");
    const { value } = await deps.store.load();
    assert.equal(await account.change(late), "refused");
    assert.deepEqual((await deps.store.load()).value, value);
    for (const change of [
      { op: "delete", id, base },
      { op: "delete-folder", id: "all", base },
      { op: "delete-folder", id: folder },
      { op: "delete-folder", id: folder, base, body: { ids: [folder] } },
      { op: "purge" },
      { op: "trash", id: "../accounts", base },
      { op: "trash", id: id + "/delete", base },
      { op: "trash", id, base, path: "/ciphers/purge" },
      { op: "move", id, base, folderId: "../../sends" },
      { op: "create-folder", body: { name: "2.x", id } },
      { op: "create-login", body: { type: 1, organizationId: id } },
      { op: "create-login", body: { type: 2 } },
      { op: "create-note", body: { type: 1 } },
      { op: "create-note", body: { type: 2, login: {} } },
      { op: "create-item", body: { type: 1, login: {} } },
      { op: "create-item", body: { type: 3, identity: {} } },
      { op: "create-item", body: { type: "3", card: {} } },
      { op: "create-item", body: { type: 4, identity: {}, organizationId: id } },
      { op: "create-item", body: { type: 5, passport: {} } },
      { op: "create-item", body: { type: 9, passport: {} } },
      { op: "favorite", id, base, favorite: true },
      { op: "favorite", id, base, favorite: true, folderId: "x" },
      { op: "update", id, base, body: { type: 1, organizationId: id } },
      { op: "update", id, base, body: { type: 1, encryptedFor: id } },
      null,
    ])
      assert.equal(await send(change), "refused");
    assert.deepEqual(upstream.requests, []);
  }));

test("An account with sealed items keeps their format", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { raw, change, detail, id, upstream } = await open(t, "v2", enrollment);
    const [sealed] = structuredClone(raw.ciphers);
    assert.ok(sealed.data && !sealed.name);
    const before = await detail(id);
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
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
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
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

test("A change that stops before it is sent can be tried again", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, snapshot, all, upstream, id } = await open(t, "v1", enrollment);
    const { account } = all;
    const stop = () => {
      throw new Error("Object stopped");
    };
    all.account = {
      change: (run) => account.change((access) => run({ ...access, submit: stop })),
    };
    const expected = await snapshot();
    assert.equal((await change("archive", { id }, expected)).status, "unknown");
    assert.equal(await snapshot(), expected);
    all.account = account;
    later(t, 61_000);
    const first = await change("archive", { id }, expected);
    assert.deepEqual([first.status, first.snapshot], ["not-applied", null]);
    assert.equal((await change("archive", { id }, expected)).status, "not-applied");
    assert.equal(upstream.requests.length, 0);
    assert.equal((await change("archive", { id })).status, "done");
  }));

test("A failure before the journal reports that nothing was sent", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, snapshot, upstream, id, sync } = await open(t, "v1", enrollment);
    const expected = await snapshot();
    const { fetch } = sync.upstream;
    sync.upstream.fetch = async () => new Response(null, { status: 503 });
    const refused = await change("archive", { id }, expected);
    assert.deepEqual([refused.status, refused.reason], ["refused", "unavailable"]);
    // After the change itself has left, the same outage leaves it unknown.
    sync.upstream.fetch = fetch;
    upstream.before = () => {
      sync.upstream.fetch = async () => new Response(null, { status: 503 });
    };
    assert.equal((await change("archive", { id })).status, "unknown");
    assert.equal(upstream.requests.length, 1);
  }));

async function emptyJournal(t) {
  const storage = database(t);
  const key = randomBytes(32).toString("base64url");
  const store = new AccountStore(storage, key);
  const ticket = newTicket("cloud-us");
  await store.begin(store.status().id, ticket);
  await store.swap(await store.load(), "active", { enrollment: true });
  return { journal: new Journal(storage, key), store, id: ticket.id };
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
    const field = await change("add-field", {
      id,
      name: "Region",
      type: "text",
      value: long,
      generate: null,
    });
    assert.deepEqual([field.status, field.reason], ["refused", "too-long"]);
    const notes = long.repeat(2);
    assert.equal((await change("create-login", { ...login, notes })).reason, "too-long");
    assert.deepEqual(upstream.requests, []);
    assert.equal(
      (await change("create-login", { ...login, notes: "a".repeat(5000) })).status,
      "done",
    );
  }));

test("A new field does not depend on the length of the fields that are already there", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { raw, change, upstream, id } = await open(t, "uri-totp", enrollment);
    const [item] = raw.ciphers;
    const user = Uint8Array.fromBase64(enrollment.userKey);
    const key = item.key ? nodeSdk.PureCrypto.unwrap_symmetric_key(item.key, user) : user;
    const value = nodeSdk.PureCrypto.symmetric_encrypt_string("a".repeat(4000), key);
    assert.ok(value.length > 5000);
    const long = { name: item.name, value, type: 1, linkedId: null };
    // Without the second copy in `data`, which would have to hold it as well.
    Object.assign(item, { fields: [long], data: null });
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
    assert.equal((await change("add-field", field)).status, "done");
    assert.deepEqual(upstream.requests[0].body.fields[0], long);
  }));

test("The digests are those that Recludat stored before the WASM module made them", () => {
  const item = {
    type: 1,
    revisionDate: "2024-01-02T03:04:05.1234567Z",
    login: { uris: [{ uri: "2.a|b|c", match: null }] },
  };
  const stored = "6e08a8b118e859abc6854af1154a2a890f501fda6cd85e88c5848477f33d1fe9";
  assert.equal(digestOf(item), stored);
  // The order of the properties, empty ones and what is no content do not count.
  const same = { fields: [], notes: null, edit: true, folderId: "a", ...item };
  assert.equal(contentOf(same, ["folderId"]), stored);
  const folders = [{ id: "b" }, { id: "a" }];
  assert.equal(foldersOf(folders), digestOf(folders.toReversed()));
});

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
    const field = { id, name: "Region", type: "text", value: "Tokyo", generate: null };
    const result = await change("add-field", field);
    assert.equal(result.status, "done", result.reason);
    assert.deepEqual(upstream.requests[0].body.attachments2, {
      "with-key": { fileName: name, key },
    });
  }));
