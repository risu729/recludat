// Values of SSH keys, bank accounts, driver's licenses and passports, in both
// item formats. The pinned Bitwarden SDK writes the items and reads the result.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { changeTool } from "../workers/mcp/change.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { slots } from "../workers/values.mjs";
import { changeAccount } from "../workers/vault/changes.mjs";
import { folder, open } from "./changes.mjs";
import { compare } from "./setup.mjs";

const groups = { 5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport" };
const shared = new Set(["name", "notes", "custom"]);
const dates = new Set(["dateOfBirth", "issueDate", "expirationDate"]);
const openSsh = /^-----BEGIN OPENSSH PRIVATE KEY-----\n/u;
const formats = { v1: "separate values", v2: "a single ciphertext" };

const ownSlots = (type) => slots[type].filter((name) => !shared.has(name));
function valueOf(field, round) {
  if (dates.has(field)) return `20${round}-02-28`;
  if (field === "pin") return `12${round}`;
  if (field === "accountType") return round % 2 ? "savings" : "checking";
  return `${field} ${round}`;
}
const valuesOf = (type, round) =>
  ownSlots(type).map((field) => ({ field, value: valueOf(field, round) }));
const contentOf = (type, round) =>
  Object.fromEntries(valuesOf(type, round).map(({ field, value }) => [field, value]));

function pkcs8(type, options) {
  return generateKeyPairSync(type, options).privateKey.export({ type: "pkcs8", format: "pem" });
}

// What OpenSSH shows for an Ed25519 key, made without the SDK.
function ed25519() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const part = (bytes) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
  };
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const wire = Buffer.concat([part(Buffer.from("ssh-ed25519")), part(raw)]);
  const digest = createHash("sha256").update(wire).digest("base64").replaceAll("=", "");
  return {
    pem: privateKey.export({ type: "pkcs8", format: "pem" }),
    publicKey: "ssh-ed25519 " + wire.toString("base64"),
    fingerprint: "SHA256:" + digest,
  };
}

async function sdkOf(t, prepared, enrollment) {
  const settings = new nodeSdk.ManagedSettingsClient();
  const client = new nodeSdk.PasswordManagerClient(
    { get_access_token: async () => undefined },
    undefined,
    settings,
  );
  t.after(() => client.free());
  await client.crypto().initialize_user_crypto({
    userId: enrollment.metadata.userId,
    email: enrollment.email,
    kdfParams: prepared.kdf,
    accountCryptographicState: prepared.accountCryptographicState,
    method: { decryptedKey: { decrypted_user_key: enrollment.userKey } },
  });
  return client.vault().ciphers();
}

// The provider and the SDK name the fingerprint differently.
function toProvider({ sshKey, ...item }) {
  if (!sshKey) return item;
  const { fingerprint: keyFingerprint, ...rest } = sshKey;
  return { ...item, sshKey: { ...rest, keyFingerprint } };
}

function toSdk({ sshKey, ...item }) {
  const known = Object.fromEntries(Object.entries(item).filter(([, value]) => value !== null));
  if (!sshKey) return known;
  const { keyFingerprint: fingerprint, ...rest } = sshKey;
  return { ...known, sshKey: { ...rest, fingerprint } };
}

// The provider's record of an item with the given type and content.
async function stored(t, { prepared, enrollment }, type, content) {
  const sdk = await sdkOf(t, prepared, enrollment);
  const [template] = prepared.ciphers;
  const group = groups[type];
  const { cipher } = await sdk.encrypt({
    id: template.id,
    collectionIds: [],
    name: "Document",
    notes: "Original note",
    type,
    [group]: content,
    favorite: false,
    reprompt: 0,
    organizationUseTotp: false,
    edit: true,
    viewPassword: true,
    creationDate: template.creationDate,
    revisionDate: template.revisionDate,
  });
  // Leave out what the SDK's own record has, but the provider's has not.
  const { type: kind, key, name, notes, data, [group]: own } = cipher;
  const record = { type: kind, key, name, notes, data, [group]: own };
  return toProvider(JSON.parse(JSON.stringify(record, (_, value) => value ?? null)));
}

// An account whose only item has the given type and content.
async function start(t, name, fixture, type, content, adjust) {
  const { prepared, enrollment } = fixture;
  const sdk = await sdkOf(t, prepared, enrollment);
  const record = await stored(t, fixture, type, content);
  const account = await open(t, name, enrollment, (sync) => {
    const [item] = sync.ciphers;
    for (const key of ["login", "secureNote", "card", "identity", "fields", "passwordHistory"])
      item[key] = null;
    Object.assign(item, record);
    adjust?.(item, enrollment);
  });
  assert.equal(Boolean(account.raw.ciphers[0].data), name === "v2");
  const { all, id, raw, snapshot, source, upstream } = account;
  const target = { change: (request) => changeAccount(all, request) };
  const item = () => raw.ciphers[0];
  const history = async () =>
    (await readTool("list_item_history", { id }, { read: account.read })).versions;
  return {
    ...account,
    item,
    history,
    view: () => sdk.decrypt(toSdk(item())),
    call: async (tool, args) => {
      const { status, reason } = await changeTool(
        tool,
        { id, snapshot: await snapshot(), ...args },
        target,
      );
      return [status, reason];
    },
    versions: async () =>
      (await source.versions(all.store.status().id, id, null)).versions.map((row) => row.id),
    last: () => upstream.requests.at(-1).body,
  };
}

const present = (content) =>
  Object.fromEntries(Object.entries(content).filter(([, value]) => value != null));

for (const [name, format] of Object.entries(formats)) {
  for (const type of [6, 7, 8]) {
    const group = groups[type];
    test(`Every value of a ${group} with ${format} can be filled, replaced, cleared and restored`, (t) =>
      compare(name, async (fixture) => {
        const account = await start(t, name, fixture, type, {});
        const { call, view, versions, item } = account;
        const fill = { values: valuesOf(type, 20) };
        assert.deepEqual(await call("set_item_values", fill), ["done", null]);
        const first = await view();
        assert.deepEqual(present(first[group]), contentOf(type, 20));
        assert.equal(first.notes, "Original note");
        // One existing value is enough to refuse.
        const [field] = ownSlots(type);
        const one = { values: [{ field, value: "Next" }] };
        assert.deepEqual(await call("set_item_values", one), ["refused", "not-empty"]);
        const before = structuredClone(item());
        const replace = { values: valuesOf(type, 21).slice(1), overwrite: true };
        assert.deepEqual(await call("set_item_values", replace), ["done", null]);
        const next = { ...contentOf(type, 21), [field]: valueOf(field, 20) };
        assert.deepEqual(present((await view())[group]), next);
        // Only a value that an item read shows has a readable old value.
        const { written } = (await account.history())[0];
        for (const { field: name, withheld, oldValue, hidden } of written) {
          const old = valueOf(name, 20);
          assert.deepEqual([withheld, oldValue], name === "pin" ? [true, undefined] : [false, old]);
          assert.equal(hidden?.length, withheld ? old.length : undefined);
        }
        // Whatever was not named keeps its exact stored text.
        if (name === "v1") {
          assert.equal(item()[group][field], before[group][field]);
          assert.equal(item().name, before.name);
        }
        const [version] = await versions();
        const last = ownSlots(type).at(-1);
        const clear = { values: [{ field: last, value: null }], overwrite: true };
        assert.deepEqual(await call("set_item_values", clear), ["done", null]);
        assert.equal((await view())[group][last] ?? null, null);
        const fields = ownSlots(type).map((entry) => ({ field: entry }));
        assert.deepEqual(await call("restore_item_values", { version, fields }), ["done", null]);
        assert.deepEqual(present((await view())[group]), contentOf(type, 20));
        // As in the official clients, only passwords and hidden custom fields
        // enter Bitwarden's own history.
        assert.equal((await view()).passwordHistory?.length ?? 0, 0);
      }));
  }

  test(`An SSH key with ${format} always keeps its three parts together`, (t) =>
    compare(name, async (fixture) => {
      const [old, next] = [ed25519(), ed25519()];
      const { privateKey } = nodeSdk.import_ssh_key(old.pem);
      const { publicKey, fingerprint } = old;
      const original = { privateKey, publicKey, fingerprint };
      const { call, view, versions, last, item, history } = await start(
        t,
        name,
        fixture,
        5,
        original,
      );
      const values = [{ field: "privateKey", value: next.pem }];
      assert.deepEqual(await call("set_item_values", { values }), ["refused", "not-empty"]);
      assert.deepEqual(await call("set_item_values", { values, overwrite: true }), ["done", null]);
      const { sshKey } = await view();
      assert.equal(sshKey.publicKey, next.publicKey);
      assert.equal(sshKey.fingerprint, next.fingerprint);
      assert.match(sshKey.privateKey, openSsh);
      assert.equal(nodeSdk.import_ssh_key(sshKey.privateKey).publicKey, next.publicKey);
      const names = ["keyFingerprint", "privateKey", "publicKey"];
      if (name === "v1") assert.deepEqual(Object.keys(last().sshKey).toSorted(), names);
      const seen = await history();
      assert.deepEqual(
        seen[0].written.map(({ field, withheld, oldValue }) => [field, withheld, oldValue]),
        [["privateKey", true, undefined]],
      );
      assert.ok(!JSON.stringify(seen).includes("PRIVATE KEY"));
      const [version] = await versions();
      const back = { version, fields: [{ field: "privateKey" }] };
      assert.deepEqual(await call("restore_item_values", back), ["done", null]);
      assert.deepEqual((await view()).sshKey, original);
      // Another change sends the key back exactly as it is stored.
      const before = structuredClone(item());
      const renamed = { values: [{ field: "name", value: "Renamed" }], overwrite: true };
      assert.deepEqual(await call("set_item_values", renamed), ["done", null]);
      assert.deepEqual((await view()).sshKey, original);
      if (name === "v1") assert.deepEqual(item().sshKey, before.sshKey);
    }));

  test(`Items of every type with ${format} accept the other changes`, async (t) => {
    const contents = { 5: nodeSdk.import_ssh_key(ed25519().pem) };
    for (const type of [6, 7, 8]) contents[type] = contentOf(type, 20);
    for (const type of [5, 6, 7, 8])
      await t.test(groups[type], (sub) =>
        compare(name, async (fixture) => {
          const { call, view } = await start(sub, name, fixture, type, contents[type]);
          const content = (await view())[groups[type]];
          for (const [tool, args] of [
            ["add_field", { name: "Region", value: "Tokyo" }],
            ["set_favorite", { favorite: true }],
            ["archive_item", {}],
            ["unarchive_item", {}],
            ["trash_item", {}],
            ["restore_item", {}],
          ])
            assert.deepEqual(await call(tool, args), ["done", null], tool);
          if (name === "v1")
            assert.deepEqual(await call("move_item", { folderId: folder }), ["done", null]);
          const after = await view();
          assert.deepEqual(after[groups[type]], content);
          assert.deepEqual(
            after.fields.map((field) => [field.name, field.value]),
            [["Region", "Tokyo"]],
          );
          assert.equal(after.favorite, true);
        }),
      );
  });
}

for (const [name, format] of Object.entries(formats))
  test(`Items of every type can be created with ${format}`, (t) =>
    compare(name, async ({ prepared, enrollment }) => {
      const sdk = await sdkOf(t, prepared, enrollment);
      const { all, raw, snapshot, upstream } = await open(t, name, enrollment);
      const target = { change: (request) => changeAccount(all, request) };
      const create = async (content) => {
        const args = { name: "Document", ...content, folderId: folder };
        if (name === "v2") delete args.folderId;
        return changeTool("create_item", { ...args, snapshot: await snapshot() }, target);
      };
      const own = ed25519();
      for (const [type, given, expected] of [
        [5, { privateKey: own.pem }, { publicKey: own.publicKey, fingerprint: own.fingerprint }],
        [5, {}, {}],
        ...[6, 7, 8].map((kind) => [kind, contentOf(kind, 20), contentOf(kind, 20)]),
      ]) {
        const group = groups[type];
        const result = await create({ [group]: given });
        assert.deepEqual([result.status, result.reason], ["done", null], group);
        const record = raw.ciphers.at(-1);
        assert.deepEqual([record.id, record.type], [result.id, type]);
        assert.equal(Boolean(record.data), name === "v2");
        const item = await sdk.decrypt(toSdk(record));
        assert.equal(item.name, "Document");
        const content = present(item[group]);
        if (type !== 5) assert.deepEqual(content, expected);
        else {
          const names = ["keyFingerprint", "privateKey", "publicKey"];
          const sent = upstream.requests.at(-1).body;
          if (name === "v1") assert.deepEqual(Object.keys(sent.sshKey).toSorted(), names);
          const { privateKey, ...rest } = content;
          assert.match(privateKey, openSsh);
          const { publicKey, fingerprint } = nodeSdk.import_ssh_key(privateKey);
          assert.deepEqual(rest, { publicKey, fingerprint, ...expected });
          assert.match(publicKey, /^ssh-ed25519 /u);
          assert.ok(!JSON.stringify(result).includes(publicKey));
        }
      }
      const [first, second] = raw.ciphers.filter(({ type }) => type === 5);
      const keys = await Promise.all([first, second].map((key) => sdk.decrypt(toSdk(key))));
      assert.notEqual(keys[0].sshKey.publicKey, keys[1].sshKey.publicKey);
      const count = upstream.requests.length;
      for (const content of [
        { sshKey: { privateKey: "Not a key" } },
        { sshKey: { privateKey: own.publicKey } },
        { passport: { issueDate: "2026-02-29" } },
        { driversLicense: { dateOfBirth: "28/02/2026" } },
        { bankAccount: { pin: "12-AB" } },
        { bankAccount: { accountType: "Checking" } },
      ])
        assert.equal((await create(content)).reason, "unsupported-value");
      for (const content of [{ sshKey: { publicKey: own.publicKey } }, { bankAccount: {} }])
        await assert.rejects(create(content));
      // The hosted provider would save these and then never show them.
      const { config } = upstream;
      const passport = { passport: contentOf(8, 20) };
      for (const featureStates of [null, {}, { "pm-32009-new-item-types": false }]) {
        upstream.config = () => Response.json({ featureStates });
        for (const type of [6, 7, 8]) {
          const { status, reason } = await create({ [groups[type]]: contentOf(type, 20) });
          assert.deepEqual([status, reason], ["refused", "type-not-offered"]);
        }
      }
      upstream.config = () => new Response(null, { status: 500 });
      assert.equal((await create(passport)).reason, "not-sent");
      assert.equal(upstream.requests.length, count);
      // The refusals leave nothing behind that stops a later call.
      assert.equal((await create({ sshKey: {} })).status, "done");
      upstream.config = config;
      assert.equal((await create(passport)).status, "done");
      const { id } = raw.ciphers.find(({ type }) => type === 6);
      const later = async (field, value) => {
        const args = { id, values: [{ field, value }], overwrite: true };
        return changeTool("set_item_values", { ...args, snapshot: await snapshot() }, target);
      };
      assert.equal((await later("pin", "12-AB")).reason, "unsupported-value");
      assert.equal((await later("accountType", "Checking")).reason, "unsupported-value");
      assert.equal((await later("accountType", "other")).status, "done");
    }));

for (const [name, format] of Object.entries(formats))
  test(`A generated SSH key with a lost answer is never generated twice with ${format}`, (t) =>
    compare(name, async ({ enrollment }) => {
      const { raw, change, read, snapshot, upstream } = await open(t, name, enrollment);
      upstream.answer = () => {
        throw new Error("Connection lost");
      };
      const args = { name: "Key", notes: null, folderId: null, content: { sshKey: {} } };
      const expected = await snapshot();
      const first = await change("create-item", args, expected);
      assert.deepEqual([first.status, first.id], ["done", raw.ciphers.at(-1).id]);
      const again = await change("create-item", args, expected);
      assert.deepEqual([again.status, again.id], ["done", first.id]);
      assert.equal(upstream.requests.length, 1);
      const seen = JSON.stringify([
        first,
        again,
        await read({ op: "changes", id: null, before: null }),
      ]);
      assert.ok(!/PRIVATE|ssh-|SHA256/u.test(seen));
      assert.ok(!/PRIVATE KEY|ssh-ed25519|SHA256/u.test(JSON.stringify(upstream.requests)));
    }));

test("An SSH key that the official clients could not read is refused", (t) =>
  compare("v1", async (fixture) => {
    const { call, upstream } = await start(
      t,
      "v1",
      fixture,
      5,
      nodeSdk.import_ssh_key(ed25519().pem),
    );
    const { privateKey } = generateKeyPairSync("ed25519");
    const locked = { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "Synthetic" };
    for (const value of [
      null,
      "Not a key",
      ed25519().publicKey,
      privateKey.export(locked),
      pkcs8("ec", { namedCurve: "secp256k1" }),
    ])
      assert.deepEqual(
        await call("set_item_values", {
          values: [{ field: "privateKey", value }],
          overwrite: true,
        }),
        ["refused", "unsupported-value"],
      );
    for (const field of ["password", "accountNumber", "surname"])
      assert.deepEqual(await call("set_item_values", { values: [{ field, value: "Next" }] }), [
        "refused",
        "unsupported-field",
      ]);
    assert.equal(upstream.requests.length, 0);
    // The largest key in ordinary use fits into the provider's limit.
    const large = pkcs8("rsa", { modulusLength: 4096 });
    const values = [{ field: "privateKey", value: large }];
    assert.deepEqual(await call("set_item_values", { values, overwrite: true }), ["done", null]);
  }));

test("A date has exactly the form that the official clients store", (t) =>
  compare("v1", async (fixture) => {
    const { call, upstream } = await start(t, "v1", fixture, 8, {});
    for (const value of ["2026-02-29", "2026-2-3", "28/02/2026", "+2026-02-28", "2026-02-28T00"])
      assert.deepEqual(await call("set_item_values", { values: [{ field: "issueDate", value }] }), [
        "refused",
        "unsupported-value",
      ]);
    assert.equal(upstream.requests.length, 0);
  }));

// A passport that another client has stored with the date "28 February 2026".
const unreadableDate = {
  v1: (item, { userKey }) => {
    const key = Uint8Array.fromBase64(userKey);
    const seal = (text) => nodeSdk.PureCrypto.symmetric_encrypt_string(text, key);
    const passport = { surname: seal("Example"), issueDate: seal("28 February 2026") };
    Object.assign(item, { key: null, name: seal("Document"), notes: null, passport });
  },
  v2: (item) => Object.assign(item, JSON.parse(readFileSync("tests/sealed-passport.json", "utf8"))),
};

for (const [name, format] of Object.entries(formats))
  test(`An unreadable value with ${format} is never taken for an empty one`, (t) =>
    compare(name, async (fixture) => {
      const adjust = unreadableDate[name];
      const { call, upstream, item, view, versions } = await start(t, name, fixture, 8, {}, adjust);
      assert.deepEqual(present((await view()).passport), { surname: "Example" });
      const values = [{ field: "issueDate", value: "2026-02-28" }];
      for (const overwrite of [false, true])
        assert.deepEqual(await call("set_item_values", { values, overwrite }), [
          "refused",
          "unsupported-item",
        ]);
      assert.equal(upstream.requests.length, 0);
      const other = { values: [{ field: "givenName", value: "Next" }] };
      assert.deepEqual(await call("set_item_values", other), ["done", null]);
      // Another client corrects the date. The kept version still has the old one.
      const [version] = await versions();
      const { passport } = await view();
      const corrected = { ...passport, issueDate: "2026-02-28" };
      Object.assign(item(), await stored(t, fixture, 8, corrected));
      assert.deepEqual(present((await view()).passport), corrected);
      const back = (field) => call("restore_item_values", { version, fields: [{ field }] });
      assert.deepEqual(await back("issueDate"), ["refused", "unreadable-version"]);
      assert.deepEqual(await back("givenName"), ["done", null]);
      const { givenName: _cleared, ...rest } = corrected;
      assert.deepEqual(present((await view()).passport), rest);
    }));

test("A public key without its private key is not replaced unasked", (t) =>
  compare("v1", async (fixture) => {
    const { publicKey, fingerprint, pem } = ed25519();
    const orphan = { privateKey: "", publicKey, fingerprint };
    const { call } = await start(t, "v1", fixture, 5, orphan);
    const values = [{ field: "privateKey", value: pem }];
    assert.deepEqual(await call("set_item_values", { values }), ["refused", "not-empty"]);
    assert.deepEqual(await call("set_item_values", { values, overwrite: true }), ["done", null]);
  }));
