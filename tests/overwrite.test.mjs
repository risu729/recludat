import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { openSnapshot } from "../.build/bw_client.js";
import { contentOf, digestOf } from "../workers/cipher.mjs";
import { changeTool } from "../workers/mcp/change.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { changeAccount } from "../workers/vault/changes.mjs";
import { readHistory } from "../workers/vault/history.mjs";
import { decrypt, folder, open } from "./changes.mjs";
import { compare } from "./setup.mjs";

const seed = "JBSWY3DPEHPK3PXP";
const oldPassword = "Synthetic-old-password"; // betterleaks:allow synthetic test vector
const oldPin = "Synthetic-old-pin";
const types = { text: 0, hidden: 1, boolean: 2 };

// Every call goes through the MCP tool, its closed schemas and Vault. A null
// `change` leaves the fixture as it is.
async function edit(t, name, enrollment, change) {
  let encrypt;
  const account = await open(t, name, enrollment, (sync) => {
    if (change === null) return;
    const [item] = sync.ciphers;
    const user = Uint8Array.fromBase64(enrollment.userKey);
    const key = item.key ? nodeSdk.PureCrypto.unwrap_symmetric_key(item.key, user) : user;
    encrypt = (text) => nodeSdk.PureCrypto.symmetric_encrypt_string(text, key);
    item.data = null;
    item.login.password = encrypt(oldPassword);
    item.login.totp = null;
    item.fields = Object.entries({
      Region: ["text", "Tokyo"],
      Pin: ["hidden", oldPin],
      Verified: ["boolean", "true"],
    }).map(([label, [type, value]]) => ({
      type: types[type],
      name: encrypt(label),
      value: encrypt(value),
      linkedId: null,
    }));
    change?.(item, encrypt);
  });
  const { all, id, raw, snapshot } = account;
  const item = () => raw.ciphers[0];
  const target = { change: (request) => changeAccount(all, request) };
  const source = {
    read: (request) =>
      request.op === "history" ? readHistory({ ...all, openSnapshot }, request) : null,
  };
  return {
    ...account,
    encrypt,
    item,
    reveal: (text) => decrypt(enrollment, item().key, text),
    call: async (tool, args) =>
      changeTool(tool, { id, snapshot: await snapshot(), ...args }, target),
    history: (args = {}) => readTool("list_item_history", { id, ...args }, source),
  };
}

const outcome = ({ status, reason }) => [status, reason];
const set = (values, overwrite) => [
  "set_item_values",
  { values, ...(overwrite === undefined ? {} : { overwrite }) },
];

test("An empty value is filled, and an existing one needs overwrite", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment);
    const { call, item, reveal, upstream, versions } = account;
    const before = structuredClone(item());
    const filled = await call(...set([{ field: "totp", value: seed }]));
    assert.deepEqual(outcome(filled), ["done", null]);
    assert.equal(reveal(item().login.totp), seed);
    for (const key of ["name", "notes", "key", "fields", "passwordHistory", "favorite"])
      assert.deepEqual(item()[key] ?? null, before[key] ?? null, key);
    assert.deepEqual({ ...item().login, totp: null }, { ...before.login, totp: null });
    // One value that exists refuses the whole call.
    const mixed = [
      { field: "notes", value: null },
      { field: "password", generate: {} },
    ];
    const refused = await call(...set(mixed));
    assert.deepEqual(outcome(refused), ["refused", "not-empty"]);
    assert.equal(upstream.requests.length, 1);
    assert.equal(versions.count(), 1);
  }));

test("A replaced password and hidden value enter Bitwarden's own history", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const unreadable = { lastUsedDate: "2020-01-01T00:00:00Z" };
    const account = await edit(t, "uri-totp", enrollment, (item, encrypt) => {
      unreadable.password = nodeSdk.PureCrypto.symmetric_encrypt_string(
        "Other key",
        nodeSdk.PureCrypto.make_user_key_aes256_cbc_hmac(),
      );
      item.passwordHistory = [
        unreadable,
        ...["a", "b", "c", "d"].map((text) => ({
          password: encrypt(text),
          lastUsedDate: "2019-01-01T00:00:00Z",
        })),
      ];
    });
    const { call, item, reveal, upstream } = account;
    const before = structuredClone(item());
    const values = [
      { field: "password", generate: { length: 30, symbols: false } },
      { field: "custom", name: "Pin", value: "New pin" },
      { field: "custom", name: "Region", value: "Osaka" },
    ];
    const result = await call(...set(values, true));
    assert.deepEqual(outcome(result), ["done", null]);
    const password = reveal(item().login.password);
    assert.match(password, /^[A-Za-z0-9]{30}$/u);
    assert.ok(!JSON.stringify([result, upstream.requests]).includes(password));
    const { passwordHistory: history } = item();
    assert.equal(history.length, 5);
    assert.deepEqual(
      history.slice(0, 2).map((entry) => reveal(entry.password)),
      ["Pin: " + oldPin, oldPassword],
    );
    // Existing entries keep their stored text, readable or not.
    assert.deepEqual(history.slice(2), before.passwordHistory.slice(0, 3));
    assert.equal(item().login.passwordRevisionDate, history[0].lastUsedDate);
    assert.deepEqual(
      item().fields.map(({ value }) => reveal(value)),
      ["Osaka", "New pin", "true"],
    );
    assert.deepEqual(
      item().fields.map(({ name, type }) => [name, type]),
      before.fields.map(({ name, type }) => [name, type]),
    );
  }));

test("Writing the same secret again does not reveal that it was the same", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, item, history } = await edit(t, "uri-totp", enrollment);
    const { password } = item().login;
    const same = await call(...set([{ field: "password", value: oldPassword }], true));
    const other = await call(...set([{ field: "password", value: "Another" }], true)); // betterleaks:allow synthetic test vector
    assert.deepEqual(outcome(same), outcome(other));
    assert.notEqual(item().login.password, password);
    assert.equal(item().passwordHistory.length, 1);
    const { versions } = await history();
    assert.deepEqual(versions[0].written, versions[1].written);
    assert.deepEqual(versions[0].written, [{ field: "password", withheld: true }]);
  }));

test("Values of the wrong form or place are refused before anything is stored", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment, (item) => {
      item.fields.push(structuredClone(item.fields[1]));
      item.fields.push({ type: 3, name: item.name, value: null, linkedId: 101 });
    });
    const { call, item, reveal, upstream, versions } = account;
    const linked = reveal(item().name);
    for (const [entry, reason] of [
      [{ field: "totp", value: "correct horse" }, "unsupported-value"],
      [{ field: "totp", value: "otpauth://hotp/a?secret=" + seed }, "unsupported-value"],
      [{ field: "name", value: null }, "unsupported-value"],
      [{ field: "custom", name: "Verified", value: "yes" }, "unsupported-value"],
      [
        { field: "custom", name: "Region", value: "otpauth://totp/a?secret=x" },
        "unsupported-value",
      ],
      [{ field: "custom", name: "Missing", value: "x" }, "field-not-found"],
      [{ field: "custom", name: "Pin", value: "x" }, "ambiguous-field"],
      [{ field: "custom", name: linked, value: "x" }, "unsupported-field"],
      [{ field: "number", value: "4111111111111111" }, "unsupported-field"],
    ])
      assert.deepEqual(outcome(await call(...set([entry], true))), ["refused", reason]);
    for (const values of [
      [],
      [{ field: "password" }],
      [{ field: "password", value: "a", generate: {} }],
      [{ field: "username", generate: {} }],
      [{ field: "custom", value: "a" }],
      [{ field: "notes", name: "Pin", value: "a" }],
      [{ field: "uris", value: "https://example.test" }],
      [
        { field: "notes", value: "a" },
        { field: "notes", value: "b" },
      ],
    ])
      await assert.rejects(call(...set(values, true)));
    assert.deepEqual(upstream.requests, []);
    assert.equal(versions.count(), 0);
  }));

test("A copy that no longer opens is listed without values and cannot be restored", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, id, sync, all, versions } = await edit(t, "uri-totp", enrollment);
    const { userId } = sync.session;
    await call(...set([{ field: "notes", value: "Next" }], true));
    const page = await versions.list(userId, id);
    const versionId = crypto.randomUUID();
    const copy = JSON.parse(page.versions[0].record);
    copy.notes = nodeSdk.PureCrypto.symmetric_encrypt_string(
      "Other key",
      nodeSdk.PureCrypto.make_user_key_aes256_cbc_hmac(),
    );
    const note = await all.notes.seal({
      versionId,
      userId,
      itemId: id,
      op: "set-values",
      base: await digestOf(contentOf(copy)),
      written: [{ field: "notes", name: null }],
    });
    const record = JSON.stringify(copy);
    await versions.save({ id: versionId, userId, itemId: id, record, note });
    const listed = (await history()).versions;
    const version = listed.find((entry) => entry.version === versionId);
    assert.deepEqual(
      listed.map(({ readable }) => readable).toSorted((left, right) => left - right),
      [false, true],
    );
    assert.deepEqual(version.written, [{ field: "notes", withheld: true }]);
    const back = { version: versionId, fields: [{ field: "notes" }] };
    const refused = await call("restore_item_values", back);
    assert.deepEqual(outcome(refused), ["refused", "unreadable-version"]);
  }));

test("The earlier item is stored before the provider is asked to replace it", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, item, id, upstream, versions, sync, all } = await edit(t, "uri-totp", enrollment);
    const { save } = versions;
    const next = [{ field: "password", value: "Synthetic-next" }]; // betterleaks:allow synthetic test vector
    // Nothing is sent when the copy cannot be stored.
    versions.save = () => Promise.reject(new Error("Storage failed"));
    assert.deepEqual(outcome(await call(...set(next, true))), ["refused", "not-sent"]);
    assert.deepEqual(upstream.requests, []);
    versions.save = save;
    // A rejected change leaves no copy behind.
    const { password } = item().login;
    upstream.before = () => {
      assert.equal(versions.count(), 1);
      return new Response(null, { status: 400 });
    };
    assert.equal((await call(...set(next, true))).status, "not-applied");
    assert.equal(versions.count(), 0);
    upstream.before = null;
    assert.equal((await call(...set(next, true))).status, "done");
    const { userId } = sync.session;
    const page = await versions.list(userId, id);
    assert.equal(JSON.parse(page.versions[0].record).login.password, password);
    // Sync cannot read what Vault wrote about the copy.
    assert.ok(!page.versions[0].note.includes("password"));
    // Another item's copy, or a changed one, does not pass Vault's check.
    const [version] = page.versions;
    const record = version.record.replace('"favorite":', '"favorite":true,"other":');
    await assert.rejects(all.notes.open({ ...version, record }, userId, id));
    await assert.rejects(all.notes.open(version, userId, folder));
  }));

test("A lost answer and another edit are told apart by the fresh item", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, item, upstream, versions } = await edit(t, "uri-totp", enrollment);
    const next = [{ field: "password", value: "Synthetic-next" }]; // betterleaks:allow synthetic test vector
    upstream.answer = () => {
      throw new Error("Connection lost");
    };
    assert.equal((await call(...set(next, true))).status, "done");
    upstream.answer = () => {
      item().favorite = !item().favorite;
      throw new Error("Connection lost");
    };
    assert.equal((await call(...set(next, true))).status, "conflict");
    assert.equal(versions.count(), 2);
    upstream.answer = null;
    upstream.before = () => {
      throw new Error("Connection lost");
    };
    assert.equal((await call(...set(next, true))).status, "unknown");
    assert.equal(versions.count(), 3);
    const now = Date.now();
    t.mock.method(Date, "now", () => now + 61_000);
    upstream.before = null;
    assert.equal((await call(...set(next, true))).status, "done");
    // The copy of the lost change went away when it was judged.
    assert.equal(versions.count(), 3);
  }));

test("History shows an old value only where the item shows that field", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, item, reveal, detail, id } = await edit(t, "uri-totp", enrollment);
    const { username } = await detail(id);
    const values = [
      { field: "username", value: "next@example.test" },
      { field: "password", value: "Synthetic-next" }, // betterleaks:allow synthetic test vector
      { field: "totp", value: seed },
      { field: "notes", value: null },
      { field: "custom", name: "Region", value: "Osaka" },
      { field: "custom", name: "Pin", value: "New pin" },
      { field: "custom", name: "Verified", value: "false" },
    ];
    const { notes } = await detail(id);
    assert.equal((await call(...set(values, true))).status, "done");
    const page = await history();
    assert.equal(page.nextBefore, null);
    const [{ written, ...version }] = page.versions;
    assert.deepEqual(version, {
      version: version.version,
      savedAt: version.savedAt,
      operation: "set",
      readable: true,
    });
    const expected = (region) => [
      { field: "username", withheld: false, oldValue: username },
      { field: "password", withheld: true },
      { field: "totp", withheld: true },
      { field: "notes", withheld: false, oldValue: notes },
      region,
      { field: "custom", name: "Pin", withheld: true },
      { field: "custom", name: "Verified", withheld: false, oldValue: true },
    ];
    const region = { field: "custom", name: "Region" };
    assert.deepEqual(written, expected({ ...region, withheld: false, oldValue: "Tokyo" }));
    for (const secret of [oldPassword, oldPin, seed])
      assert.ok(!JSON.stringify(page).includes(secret));
    // The owner hides the field later. Its earlier visible value follows.
    item().fields[0].type = types.hidden;
    const hidden = (await history()).versions[0].written;
    assert.deepEqual(hidden, expected({ ...region, withheld: true }));
    const back = { version: version.version, fields: [region] };
    const refused = await call("restore_item_values", back);
    assert.deepEqual(outcome(refused), ["refused", "field-type-changed"]);
    assert.equal(reveal(item().fields[0].value), "Osaka");
  }));

test("Restoring returns values without showing them and can itself be undone", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, item, reveal } = await edit(t, "uri-totp", enrollment);
    const fields = [{ field: "password" }, { field: "totp" }, { field: "custom", name: "Pin" }];
    const values = ["Synthetic-next", seed, "New pin"].map((value, index) => ({
      ...fields[index],
      value,
    }));
    assert.equal((await call(...set(values, true))).status, "done");
    const [{ version }] = (await history()).versions;
    const restored = await call("restore_item_values", { version, fields });
    assert.deepEqual(outcome(restored), ["done", null]);
    assert.ok(!JSON.stringify(restored).includes(oldPassword));
    assert.equal(reveal(item().login.password), oldPassword);
    assert.equal(item().login.totp ?? null, null);
    assert.equal(reveal(item().fields[1].value), oldPin);
    const page = await history();
    assert.equal(page.versions[0].operation, "restore");
    assert.equal(page.versions[0].restoredFrom, version);
    const undone = { version: page.versions[0].version, fields };
    assert.equal((await call("restore_item_values", undone)).status, "done");
    assert.equal(reveal(item().login.password), "Synthetic-next");
    const absent = { version: crypto.randomUUID(), fields };
    const missing = await call("restore_item_values", absent);
    assert.deepEqual(outcome(missing), ["refused", "version-not-found"]);
  }));

test("URIs change one by one, and the others keep their match rule", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, item, detail, id, upstream } = await edit(
      t,
      "uri-totp",
      enrollment,
      (cipher, encrypt) => {
        cipher.login.uris = [
          { uri: encrypt("https://one.example.test/"), uriChecksum: null, match: 3 },
          { uri: encrypt("https://user:pass@two.example.test/"), uriChecksum: null, match: null }, // betterleaks:allow synthetic test vector
          { uri: encrypt("otpauth://totp/a?secret=" + seed), uriChecksum: null, match: null },
        ];
      },
    );
    const before = structuredClone(item().login.uris);
    const missing = { remove: ["https://user:pass@two.example.test/"] }; // betterleaks:allow synthetic test vector
    assert.deepEqual(outcome(await call("edit_item_uris", missing)), ["refused", "uri-not-found"]);
    const code = { remove: ["otpauth://totp/a?secret=" + seed] };
    assert.deepEqual(outcome(await call("edit_item_uris", code)), ["refused", "uri-not-found"]);
    const present = { add: ["https://one.example.test/"] };
    assert.equal((await call("edit_item_uris", present)).status, "unchanged");
    assert.deepEqual(upstream.requests, []);
    const change = {
      add: ["https://three.example.test/login"],
      remove: ["https://two.example.test/"],
    };
    assert.deepEqual(outcome(await call("edit_item_uris", change)), ["done", null]);
    assert.deepEqual(item().login.uris.slice(0, 2), [before[0], before[2]]);
    const { uris } = await detail(id);
    assert.deepEqual(uris, ["https://one.example.test/", "https://three.example.test/login"]);
    const [{ version, written }] = (await history()).versions;
    assert.deepEqual(written, [
      {
        field: "uris",
        withheld: false,
        oldValue: ["https://one.example.test/", "https://two.example.test/"],
      },
    ]);
    assert.equal((await call("restore_item_uris", { version })).status, "done");
    assert.equal(item().login.uris.length, 3);
    assert.equal(item().login.uris[0].match, 3);
  }));

test("History pages, follows the snapshot and needs a personal item", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, item, snapshot } = await edit(t, "uri-totp", enrollment);
    for (let index = 0; index < 11; index += 1)
      await call(...set([{ field: "notes", value: "Note " + index }], true));
    const first = await history({ snapshot: await snapshot() });
    assert.equal(first.versions.length, 10);
    assert.equal(first.versions[0].written[0].oldValue, "Note 9");
    const last = await history({ before: first.nextBefore, snapshot: first.snapshot });
    assert.equal(last.versions.length, 1);
    assert.equal(last.nextBefore, null);
    await assert.rejects(history({ snapshot: "0".repeat(64) }));
    await assert.rejects(history({ before: crypto.randomUUID() }));
    item().deletedDate = item().revisionDate;
    assert.equal((await history()).versions.length, 10);
    const trashed = await call(...set([{ field: "notes", value: "x" }], true));
    assert.deepEqual(outcome(trashed), ["refused", "in-trash"]);
  }));

test("An item with a single ciphertext changes only in the chosen values", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { all, read, raw, snapshot, history, upstream } = await edit(t, "v2", enrollment, null);
    const target = { change: (request) => changeAccount(all, request) };
    const call = async (tool, args) =>
      changeTool(tool, { ...args, snapshot: await snapshot() }, target);
    const created = await call("create_login", {
      name: "Sealed",
      username: "synthetic@example.test",
      uris: ["https://one.example.test/", "https://two.example.test/"],
    });
    assert.deepEqual(outcome(created), ["done", null]);
    const { id } = created;
    assert.ok(raw.ciphers.find((entry) => entry.id === id).data);
    const detail = async () => (await read({ op: "item", id, snapshot: null, totp: true })).item;
    const before = await detail();
    const filled = { id, values: [{ field: "totp", value: seed }] };
    assert.deepEqual(outcome(await call("set_item_values", filled)), ["done", null]);
    const code = await detail();
    assert.match(code.totp.value, /^\d{6}$/u);
    const empty = { hasTotp: false, totp: null, revisionDate: null };
    assert.deepEqual({ ...code, ...empty }, { ...before, ...empty });
    const next = {
      id,
      values: [
        { field: "password", generate: {} },
        { field: "username", value: "next@example.test" },
      ],
    };
    assert.deepEqual(outcome(await call("set_item_values", next)), ["refused", "not-empty"]);
    assert.equal((await call("set_item_values", { ...next, overwrite: true })).status, "done");
    const removal = { id, remove: ["https://one.example.test/"] };
    assert.equal((await call("edit_item_uris", removal)).status, "done");
    const changed = await detail();
    assert.equal(changed.username, "next@example.test");
    assert.deepEqual(changed.uris, ["https://two.example.test/"]);
    const { versions } = await history({ id });
    assert.equal(versions.length, 3);
    const fields = [{ field: "username" }, { field: "password" }];
    const back = { id, version: versions[1].version, fields };
    assert.equal((await call("restore_item_values", back)).status, "done");
    assert.equal((await detail()).username, before.username);
    const list = { id, version: versions[0].version };
    assert.equal((await call("restore_item_uris", list)).status, "done");
    assert.deepEqual((await detail()).uris, before.uris);
    // The provider only ever sees the one ciphertext.
    for (const { body } of upstream.requests) assert.ok(!body.login?.password && !body.fields);
  }));
