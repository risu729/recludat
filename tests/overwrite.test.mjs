import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { isTotpSeed } from "../packages/provider/src/totp";
import { changeTool } from "../workers/mcp/change.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { changeAccount } from "../workers/vault/changes.mjs";
import { decrypt, open } from "./changes.mjs";
import { compare } from "./setup.mjs";

const seed = "JBSWY3DPEHPK3PXP";
const oldPassword = "Synthetic-old-password"; // betterleaks:allow synthetic test vector
const oldPin = "Synthetic-old-pin";
const types = { text: 0, hidden: 1, boolean: 2 };

// Give the item a key of its own, as current clients do.
function rekey(item, user) {
  const own = nodeSdk.PureCrypto.make_user_key_aes256_cbc_hmac();
  function walk(value) {
    if (typeof value === "string" && /^2\.[^|]+\|/u.test(value))
      return nodeSdk.PureCrypto.symmetric_encrypt_string(
        nodeSdk.PureCrypto.symmetric_decrypt_string(value, user),
        own,
      );
    if (Array.isArray(value)) return value.map(walk);
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, walk(entry)]));
  }
  Object.assign(item, walk(item), { key: nodeSdk.PureCrypto.wrap_symmetric_key(own, user) });
}

// Every call goes through the MCP tool, its closed schemas and Vault. A null
// `change` leaves the fixture as it is.
async function edit(t, name, enrollment, change, keyed = false) {
  let encrypt;
  const account = await open(t, name, enrollment, (sync) => {
    if (change === null) return;
    const [item] = sync.ciphers;
    const user = Uint8Array.fromBase64(enrollment.userKey);
    if (keyed) rekey(item, user);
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
  const send = (request) => changeAccount(all, request);
  return {
    ...account,
    encrypt,
    item,
    reveal: (text) => decrypt(enrollment, item().key, text),
    call: async (tool, args) => changeTool(tool, { id, snapshot: await snapshot(), ...args }, send),
    history: (args = {}) => readTool("list_item_history", { id, ...args }, account.read),
    get: () => readTool("get_item", { id }, account.read),
  };
}

const addresses = async (item) => (await item).uris.map(({ uri }) => uri);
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

for (const name of ["uri-totp", "v2"])
  test(`A generated custom field is hidden and never returned: ${name}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const account = await edit(t, name, enrollment, null);
      const { call, get, id, item, reveal, upstream } = account;
      const generate = { length: 4, uppercase: false, lowercase: false, symbols: false };
      const pin = { name: "New pin", hidden: true, generate };
      const results = [await call("add_field", pin)];
      const last = async () => (await get()).item.fields.at(-1);
      const shown = (length, ...characters) => ({
        type: "hidden",
        name: pin.name,
        hidden: { length, characters },
      });
      assert.deepEqual(await last(), shown(4, "digits"));
      const stored = () => reveal(item().fields.at(-1).value);
      const values = name === "v2" ? [] : [stored()];
      const next = [{ field: "custom", name: pin.name, generate: { length: 30, symbols: false } }];
      assert.deepEqual(outcome(await call(...set(next))), ["refused", "not-empty"]);
      results.push(await call(...set(next, true)));
      assert.deepEqual(await last(), shown(30, "lowercase", "uppercase", "digits"));
      if (name !== "v2") {
        values.push(stored());
        assert.match(values[0], /^\d{4}$/u);
        assert.match(values[1], /^[A-Za-z0-9]{30}$/u);
        assert.equal(reveal(item().passwordHistory[0].password), `${pin.name}: ${values[0]}`);
        assert.ok(!JSON.stringify([results, upstream.requests]).includes(values[1]));
      }
      const done = { status: "done", reason: null, id };
      for (const { snapshot: _snapshot, ...result } of results) assert.deepEqual(result, done);
    }));

// Such a value would be taken for an authenticator key and never be released.
// About one of nine values of this policy looks like one.
test("A generated value never looks like an authenticator key", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const names = Array.from({ length: 20 }, (_, index) => "Code " + index);
    const { call, item, reveal } = await edit(t, "uri-totp", enrollment, (found, encrypt) => {
      const field = { type: types.hidden, value: null, linkedId: null };
      found.fields = names.map((name) => ({ ...field, name: encrypt(name) }));
    });
    const generate = { length: 16, lowercase: false, symbols: false };
    const values = names.map((name) => ({ field: "custom", name, generate }));
    for (const _round of [1, 2, 3]) {
      assert.deepEqual(outcome(await call(...set(values, true))), ["done", null]);
      for (const { value } of item().fields) {
        assert.match(reveal(value), /^[A-Z0-9]{16}$/u);
        assert.ok(!isTotpSeed(reveal(value)));
      }
    }
    for (let index = 0; index < 30; index += 1) {
      const added = { name: "New " + index, hidden: true, generate };
      assert.deepEqual(outcome(await call("add_field", added)), ["done", null]);
      assert.ok(!isTotpSeed(reveal(item().fields.at(-1).value)));
    }
  }));

test("Writing the same secret again does not reveal that it was the same", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, item, history, get } = await edit(t, "uri-totp", enrollment);
    const { password } = item().login;
    const { item: before } = await get();
    const same = await call(...set([{ field: "password", value: oldPassword }], true));
    // Neither do the dates that an item read shows.
    const { item: read } = await get();
    assert.equal(read.passwordHistory.length, 1);
    assert.ok(read.passwordRevisionDate > (before.passwordRevisionDate ?? ""));
    const other = await call(...set([{ field: "password", value: "Another" }], true)); // betterleaks:allow synthetic test vector
    assert.deepEqual(outcome(same), outcome(other));
    assert.notEqual(item().login.password, password);
    assert.equal(item().passwordHistory.length, 2);
    const { versions } = await history();
    assert.deepEqual(versions[0].written, versions[1].written);
    const { hidden, ...written } = versions[0].written[0];
    assert.deepEqual(written, { field: "password", withheld: true });
    assert.equal(hidden.length, oldPassword.length);
    // The same holds for a hidden field and for bringing back an equal value.
    const pin = { field: "custom", name: "Pin" };
    assert.equal((await call(...set([{ ...pin, value: oldPin }], true))).status, "done");
    const [{ version }] = (await history()).versions;
    const back = { version, fields: [pin] };
    assert.equal((await call("restore_item_values", back)).status, "done");
    assert.deepEqual(
      (await get()).item.passwordHistory.map(({ field }) => field),
      ["Pin", "Pin", null, null],
    );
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
      // get_item would show a value that is generated into these.
      [{ field: "custom", name: "Region", generate: {} }, "unsupported-field"],
      [{ field: "custom", name: "Verified", generate: {} }, "unsupported-field"],
      [{ field: "number", value: "4111111111111111" }, "unsupported-field"],
    ])
      assert.deepEqual(outcome(await call(...set([entry], true))), ["refused", reason]);
    for (const values of [
      [],
      [{ field: "password" }],
      [{ field: "password", value: "a", generate: {} }],
      [{ field: "username", generate: {} }],
      [{ field: "password", generate: { length: 7 } }],
      [{ field: "custom", name: "Pin", generate: { length: 3 } }],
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
    const { call, history, id, sync, versions } = await edit(t, "uri-totp", enrollment);
    const { userId } = sync.session;
    await call(...set([{ field: "notes", value: "Next" }], true));
    const page = await versions.list(userId, id);
    const versionId = crypto.randomUUID();
    const copy = page.versions[0].item;
    copy.notes = nodeSdk.PureCrypto.symmetric_encrypt_string(
      "Other key",
      nodeSdk.PureCrypto.make_user_key_aes256_cbc_hmac(),
    );
    await versions.save({
      id: versionId,
      userId,
      itemId: id,
      item: copy,
      op: "set-values",
      written: [{ field: "notes", name: null }],
    });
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

test("One unlock opens an item with all its copies, and a lost one leaves the others", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment);
    const { call, get, history, item, versions, id, opened } = account;
    const region = (value) => [{ field: "custom", name: "Region", value }];
    for (const value of ["Osaka", "Nagoya", "Kobe"])
      assert.equal((await call(...set(region(value), true))).status, "done");
    // From before the account got another key, and one that is no item at all.
    const foreign = nodeSdk.PureCrypto.symmetric_encrypt_string("x", randomBytes(64));
    const written = [{ field: "custom", name: "Region" }];
    for (const broken of [
      { ...item(), name: foreign },
      { id: item().id, type: 1 },
    ])
      await versions.save({
        id: crypto.randomUUID(),
        userId: enrollment.metadata.userId,
        itemId: id,
        item: broken,
        op: "set-values",
        written,
      });
    await history();
    const before = opened.length;
    const { item: shown, history: recent } = await get();
    assert.equal(opened.length, before + 1);
    const page = await history();
    assert.equal(opened.length, before + 2);
    assert.deepEqual(recent.versions, page.versions);
    assert.ok(!("repeated" in shown));
    assert.deepEqual(
      page.versions.map(({ readable, written: [entry] }) => [readable, entry.oldValue]),
      [
        [false, undefined],
        [false, undefined],
        [true, "Nagoya"],
        [true, "Osaka"],
        [true, "Tokyo"],
      ],
    );
  }));

test("The earlier item is stored before the provider is asked to replace it", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, item, id, upstream, versions, sync } = await edit(t, "uri-totp", enrollment);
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
    assert.equal(page.versions[0].item.login.password, password);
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
      return new Response(null, { status: 200 });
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
    // The read that judges the lost change also renews the snapshot.
    assert.deepEqual(outcome(await call(...set(next, true))), ["refused", "stale-snapshot"]);
    assert.equal(versions.count(), 2);
    assert.equal((await call(...set(next, true))).status, "done");
    assert.equal(versions.count(), 3);
  }));

test("A copy stays unless the provider still has the old item or refused", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment);
    const { call, encrypt, item, raw, snapshot, upstream, versions } = account;
    const next = [{ field: "password", value: "Synthetic-next" }]; // betterleaks:allow synthetic test vector
    // The change arrives, and another client then encrypts the item again.
    upstream.answer = () => {
      item().login.password = encrypt("Synthetic-next");
      item().passwordHistory = null;
      throw new Error("Connection lost");
    };
    const first = await snapshot();
    const lost = ["set_item_values", { ...set(next, true)[1], snapshot: first }];
    assert.equal((await call(...lost)).status, "unknown");
    const now = Date.now();
    const clock = t.mock.method(Date, "now", () => now + 61_000);
    assert.equal((await call(...lost)).status, "conflict");
    assert.equal(versions.count(), 1);
    // The change arrives, and the item is then deleted for good.
    upstream.answer = () => {
      raw.ciphers.splice(0, 1);
      throw new Error("Connection lost");
    };
    const second = ["set_item_values", { ...set(next, true)[1], snapshot: await snapshot() }];
    assert.equal((await call(...second)).status, "unknown");
    clock.mock.mockImplementation(() => now + 122_000);
    assert.equal((await call(...second)).status, "conflict");
    assert.equal(versions.count(), 2);
  }));

test("Text that the provider would reject is refused before anything is stored", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, upstream, versions } = await edit(t, "uri-totp", enrollment);
    for (const values of [
      [{ field: "username", value: "a".repeat(1000) }],
      [{ field: "custom", name: "Pin", value: "a".repeat(4000) }],
    ])
      assert.deepEqual(outcome(await call(...set(values, true))), ["refused", "too-long"]);
    assert.deepEqual(upstream.requests, []);
    assert.equal(versions.count(), 0);
  }));

test("History shows an old value only where the item shows that field", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment);
    const { call, history, item, reveal, detail, id } = account;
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
      {
        field: "password",
        withheld: true,
        hidden: { length: oldPassword.length, characters: ["lowercase", "uppercase", "symbols"] },
      },
      { field: "totp", withheld: true, hidden: null },
      { field: "notes", withheld: false, oldValue: notes },
      region,
      {
        field: "custom",
        name: "Pin",
        withheld: true,
        hidden: { length: oldPin.length, characters: ["lowercase", "uppercase", "symbols"] },
      },
      { field: "custom", name: "Verified", withheld: false, oldValue: true },
    ];
    const region = { field: "custom", name: "Region" };
    assert.deepEqual(written, expected({ ...region, withheld: false, oldValue: "Tokyo" }));
    for (const secret of [oldPassword, oldPin, seed])
      assert.ok(!JSON.stringify(page).includes(secret));
    // One read of the item has the same versions and Bitwarden's own history.
    const { snapshot, ...single } = await account.get();
    assert.equal(snapshot, page.snapshot);
    assert.deepEqual(single.history, { versions: page.versions, more: false, nextBefore: null });
    const facts = (text, characters) => ({ length: text.length, characters });
    const letters = ["lowercase", "uppercase", "symbols"];
    assert.deepEqual(single.item.hidden, {
      password: facts("Synthetic-next", letters),
      totp: facts(seed, ["uppercase", "digits"]),
    });
    assert.deepEqual(single.item.fields[1], {
      type: "hidden",
      name: "Pin",
      hidden: facts("New pin", ["lowercase", "uppercase", "space"]),
    });
    assert.deepEqual(
      single.item.passwordHistory.slice(0, 2).map(({ field, hidden: old }) => [field, old]),
      [
        ["Pin", facts(oldPin, letters)],
        [null, facts(oldPassword, letters)],
      ],
    );
    assert.ok(single.item.passwordRevisionDate);
    for (const secret of [oldPassword, oldPin, seed, "Synthetic-next", "New pin"])
      assert.ok(!JSON.stringify(single).includes(secret));
    // The owner hides the field later. Its earlier visible value follows.
    item().fields[0].type = types.hidden;
    const hidden = (await history()).versions[0].written;
    assert.deepEqual(hidden, expected({ ...region, withheld: true }));
    const back = { version: version.version, fields: [region] };
    const refused = await call("restore_item_values", back);
    assert.deepEqual(outcome(refused), ["refused", "field-type-changed"]);
    assert.equal(reveal(item().fields[0].value), "Osaka");
  }));

test("A name that a hidden field shares never shows an old value", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, item, encrypt } = await edit(t, "uri-totp", enrollment);
    const values = [{ field: "custom", name: "Region", value: "Osaka" }];
    assert.equal((await call(...set(values, true))).status, "done");
    const visible = { field: "custom", name: "Region", withheld: false, oldValue: "Tokyo" };
    assert.deepEqual((await history()).versions[0].written, [visible]);
    // The owner hides the field and adds a visible one with the same name.
    item().fields[0].type = types.hidden;
    const other = { type: types.text, name: encrypt("Region"), value: encrypt("Kyoto") };
    item().fields.push({ ...other, linkedId: null });
    const withheld = { field: "custom", name: "Region", withheld: true };
    assert.deepEqual((await history()).versions[0].written, [withheld]);
  }));

test("A release to a Worker is checked before it is written or restored", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const worker = "vpass";
    const valid = worker + "+username+password+Pin+card=main";
    const name = "recludat";
    const account = await edit(t, "uri-totp", enrollment, (item, encrypt) => {
      // Another client can still save a mistake.
      const mistake = encrypt(worker);
      item.fields.push({ type: types.text, name: encrypt(name), value: mistake, linkedId: null });
    });
    const { call, history, item, reveal, upstream } = account;
    const write = async (value) =>
      outcome(await call(...set([{ field: "custom", name, value }], true)));
    for (const value of [worker, worker + "+password=x", "username", " "])
      assert.deepEqual(await write(value), ["refused", "unsupported-value"]);
    assert.deepEqual(upstream.requests, []);
    // The Worker need not be in a list yet.
    assert.deepEqual(await write(valid), ["done", null]);
    assert.equal(reveal(item().fields.at(-1).value), valid);
    const [first] = (await history()).versions;
    assert.deepEqual(await write(null), ["done", null]);
    const [second] = (await history()).versions;
    const restore = async ({ version }) =>
      outcome(await call("restore_item_values", { version, fields: [{ field: "custom", name }] }));
    assert.deepEqual(await restore(first), ["refused", "unsupported-value"]);
    assert.deepEqual(await restore(second), ["done", null]);
    assert.equal(reveal(item().fields.at(-1).value), valid);
    const [third] = (await history()).versions;
    assert.deepEqual(await restore(third), ["done", null]);
    assert.equal(item().fields.at(-1).value, null);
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
    assert.deepEqual(
      uris.map(({ uri }) => uri),
      ["https://one.example.test/", null, "https://three.example.test/login"],
    );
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

test("A URI that clients leave out keeps its place and its text", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const address = (name) => "https://" + name + ".example.test/";
    const sum = async (text) =>
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
      ).toBase64();
    const sums = { one: await sum(address("one")), three: await sum(address("three")) };
    const { call, history, item, detail, id } = await edit(
      t,
      "uri-totp",
      enrollment,
      (cipher, encrypt) => {
        const uri = (name, uriChecksum) => ({
          uri: encrypt(address(name)),
          uriChecksum,
          match: null,
        });
        cipher.login.uris = [
          uri("unchecked", null),
          uri("one", encrypt(sums.one)),
          uri("wrong", encrypt(sums.one)),
          uri("three", encrypt(sums.three)),
        ];
      },
      true,
    );
    const before = structuredClone(item().login.uris);
    assert.deepEqual(await addresses(detail(id)), [address("one"), address("three")]);
    const removal = { remove: [address("one")] };
    assert.deepEqual(outcome(await call("edit_item_uris", removal)), ["done", null]);
    assert.deepEqual(item().login.uris, [before[0], before[2], before[3]]);
    // Adding one that no client shows writes it with a correct checksum.
    const added = { add: [address("wrong")] };
    assert.equal((await call("edit_item_uris", added)).status, "done");
    assert.deepEqual(await addresses(detail(id)), [address("three"), address("wrong")]);
    // The first version comes back whole, and its bad checksums stay bad.
    const { version } = (await history()).versions.at(-1);
    assert.equal((await call("restore_item_uris", { version })).status, "done");
    assert.equal(item().login.uris.length, 4);
    assert.deepEqual(await addresses(detail(id)), [address("one"), address("three")]);
  }));

test("A history page ends before it exceeds the response limit", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { call, history, get } = await edit(t, "uri-totp", enrollment, (item, encrypt) => {
      item.fields = Array.from({ length: 20 }, (_, index) => ({
        type: types.text,
        name: encrypt("Field " + index),
        value: encrypt("a".repeat(3500)),
        linkedId: null,
      }));
    });
    const values = Array.from({ length: 20 }, (_, index) => ({
      field: "custom",
      name: "Field " + index,
      value: "b".repeat(3500),
    }));
    for (let index = 0; index < 4; index += 1)
      assert.equal((await call(...set(values, true))).status, "done");
    const first = await history();
    assert.equal(first.versions.length, 2);
    assert.ok(JSON.stringify(first).length < 200 * 1024);
    // The item itself leaves room for one version only.
    const whole = await get();
    assert.equal(whole.item.fields.length, 20);
    const [{ version }] = first.versions;
    assert.deepEqual(whole.history, {
      versions: first.versions.slice(0, 1),
      more: true,
      nextBefore: version,
    });
    const next = await history({ before: version });
    assert.equal(next.versions[0].version, first.versions[1].version);
    const last = await history({ before: first.nextBefore });
    assert.equal(last.versions.length, 2);
    assert.equal(last.nextBefore, null);
    assert.equal(last.versions[1].written[0].oldValue, "a".repeat(3500));
  }));

test("An item can be read without room for its history or if that is unreadable", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const account = await edit(t, "uri-totp", enrollment, (item, encrypt) => {
      item.fields = Array.from({ length: 30 }, (_, index) => ({
        type: types.text,
        name: encrypt("Field " + index),
        value: encrypt("a".repeat(3500)),
        linkedId: null,
      }));
      item.notes = encrypt("b".repeat(3500));
    });
    const { call, get, item, encrypt, history } = account;
    const names = Array.from({ length: 20 }, (_, index) => "Field " + index);
    const values = names.map((name) => ({ field: "custom", name, value: "c".repeat(3500) }));
    assert.equal((await call(...set(values, true))).status, "done");
    assert.equal((await get()).history.versions.length, 1);
    item().fields.push(
      ...Array.from({ length: 10 }, (_, index) => ({
        type: types.text,
        name: encrypt("More " + index),
        value: encrypt("d".repeat(3500)),
        linkedId: null,
      })),
    );
    const cut = await get();
    assert.equal(cut.item.fields.length, 40);
    assert.deepEqual(cut.history, { versions: [], more: true, nextBefore: null });
    assert.equal((await history()).versions.length, 1);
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
    const send = (request) => changeAccount(all, request);
    const call = async (tool, args) =>
      changeTool(tool, { ...args, snapshot: await snapshot() }, send);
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
    const { password } = before.hidden;
    assert.deepEqual(before.hidden.totp, null);
    assert.equal(password.length, 20);
    const totp = { length: seed.length, characters: ["uppercase", "digits"] };
    assert.deepEqual(code.hidden, { password, totp });
    const empty = { hasTotp: false, totp: null, revisionDate: null, hidden: null };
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
    assert.deepEqual(changed.uris, [{ uri: "https://two.example.test/", match: null }]);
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

test("Unknown content of a sealed item survives every replacement", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { call, item, raw, detail, history, id } = await edit(t, "v2", enrollment, null);
    // The same synthetic item with 2048 characters that no client reads.
    const { data } = JSON.parse(readFileSync("tests/sealed-item.json", "utf8"));
    const size = () => Uint8Array.fromBase64(JSON.parse(item().data).envelope).length;
    raw.ciphers[0].data = data;
    const before = await detail(id);
    const [{ key, attachments }] = structuredClone(raw.ciphers);
    const values = [
      { field: "notes", value: "Next" },
      { field: "name", value: "Renamed" },
    ];
    assert.deepEqual(outcome(await call(...set(values, true))), ["done", null]);
    assert.equal((await detail(id)).name, "Renamed");
    assert.ok(size() > 2048);
    const { version } = (await history()).versions[0];
    const back = { version, fields: [{ field: "notes" }, { field: "name" }] };
    assert.deepEqual(outcome(await call("restore_item_values", back)), ["done", null]);
    assert.ok(size() > 2048);
    const { revisionDate: _after, ...after } = await detail(id);
    const { revisionDate: _before, ...same } = before;
    assert.deepEqual(after, same);
    assert.deepEqual(item().key, key);
    assert.deepEqual(item().attachments, attachments);
  }));
