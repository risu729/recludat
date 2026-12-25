import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { pull } from "../workers/sync/session.mjs";
import { collect, disconnected, loginRequest, readLogin } from "../workers/vault/login.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { openProvider } from "../workers/provider.mjs";
import { open } from "./changes.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { compare } from "./setup.mjs";

const url = "https://bank.example.test/login";
const text = (name, value) => ({ name, value, type: 0 });
const hidden = (name, value) => ({ name, value, type: 1 });
const kogane = (value = "") => text("kogane", value);
const regex = { uri: "bank", match: 4 };

let last = 0;
const [username, password] = ["user", "secret"];
const builtin = { username, password };
function item(patch = {}) {
  const uris = [{ uri: "https://example.test", match: null }];
  return { id: "item-" + ++last, type: 1, inactive: false, uris, fields: [], ...builtin, ...patch };
}
// Shows what the WASM module shows: which values exist, but not the values.
function provider(items, uriContext = { equivalentDomains: [], defaultMatch: 0 }) {
  return {
    uriContext,
    items: items.map((saved) => ({
      ...saved,
      username: Boolean(saved.username),
      password: Boolean(saved.password),
      fields: saved.fields.map(({ value: _value, code = false, ...field }) => ({ ...field, code })),
    })),
    opened: {
      async field(id, slot, code) {
        assert.equal(code, false);
        const saved = items.find((entry) => entry.id === id);
        const [group, name] = slot.split(".");
        const value = group === "login" ? saved[name] : saved.fields[name].value;
        if (typeof value !== "string") throw new Error("provider-refused");
        return JSON.stringify({ kind: "text", value });
      },
    },
  };
}
const ask = (items, input = {}, context = undefined) =>
  collect(provider(items, context), loginRequest({ url, ...input }));
const login = (name, rest = {}) => ({ name, ...builtin, fields: {}, ...rest });
const ok = (...logins) => ({ status: "ok", logins });
const none = { status: "none" };
const several = { status: "several" };
const unsupported = { status: "unsupported" };

test("One match is enough, and of several the marked one is used", async () => {
  const elsewhere = item({ uris: [{ uri: "https://other.test", match: null }] });
  const unusable = [
    item({ inactive: true }),
    item({ type: 2, uris: [] }),
    item({ uris: [] }),
    item({ uris: [{ uri: "androidapp://test.example", match: null }] }),
    item({ uris: [{ uri: "https://example.test", match: 5 }] }),
    item({ inactive: true, fields: [kogane("other")] }),
    item({ uris: [{ uri: "https://other.test", match: null }], fields: [kogane("other")] }),
  ];
  assert.deepEqual(await ask([elsewhere, ...unusable]), none);
  assert.deepEqual(await ask([elsewhere, item(), ...unusable]), ok(login(null)));
  assert.deepEqual(await ask([item(), item()]), several);
  const marked = item({ username: "second", fields: [kogane("main")] });
  const chosen = ok(login("main", { username: "second" }));
  assert.deepEqual(await ask([marked]), chosen);
  assert.deepEqual(await ask([item(), marked, item()]), chosen);
  assert.deepEqual(await ask([item(), item({ fields: [kogane()] })]), ok(login(null)));
  assert.deepEqual(await ask([marked, item({ fields: [kogane()] })]), several);
  assert.deepEqual(await ask([item({ fields: [text("Kogane", "x")] }), item()]), several);
});

test("A name selects one marked item", async () => {
  const items = [
    item({ username: "bank", fields: [kogane("bank")] }),
    item({ username: "card", fields: [kogane("card")] }),
  ];
  assert.deepEqual(await ask(items), several);
  assert.deepEqual(await ask(items, { name: "card" }), ok(login("card", { username: "card" })));
  assert.deepEqual(await ask(items, { name: "Card" }), none);
  assert.deepEqual(await ask([item()], { name: "card" }), none);
  assert.deepEqual(await ask([...items, ...items], { name: "card" }), several);
});

test("All marked items come together, each with its own name", async () => {
  const [a, b] = ["a", "b"].map((name) => item({ username: name, fields: [kogane(name)] }));
  const many = { many: true };
  const both = ok(login("a", { username: "a" }), login("b", { username: "b" }));
  assert.deepEqual(await ask([a, item(), b], many), both);
  assert.deepEqual(await ask([a], many), ok(login("a", { username: "a" })));
  assert.deepEqual(await ask([item()], many), none);
  assert.deepEqual(await ask([a, item({ fields: [kogane("a")] })], many), several);
  const unnamed = { status: "missing", field: "kogane" };
  for (const value of ["", null])
    assert.deepEqual(await ask([a, item({ fields: [text("kogane", value)] })], many), unnamed);
  const possible = item({ uris: [regex], fields: [kogane("c")] });
  assert.deepEqual(await ask([a, possible], many), unsupported);
  assert.deepEqual(
    await ask([a, item({ uris: [regex] })], many),
    ok(login("a", { username: "a" })),
  );
  assert.deepEqual(await ask([a, b], { ...many, fields: ["pin"] }), {
    status: "missing",
    field: "pin",
    name: "a",
  });
});

test("Vault runs no pattern and guesses no setting", async () => {
  const possible = { uris: [regex] };
  const marked = item({ fields: [kogane("main")] });
  assert.deepEqual(await ask([item(possible)]), unsupported);
  assert.deepEqual(await ask([item(), item(possible)]), unsupported);
  assert.deepEqual(await ask([marked, item(possible)]), ok(login("main")));
  const both = item({ ...possible, fields: [kogane("main")] });
  assert.deepEqual(await ask([item(), both]), unsupported);
  assert.deepEqual(await ask([marked, both]), unsupported);
  assert.deepEqual(await ask([marked, both], { name: "other" }), none);
  // Another URI of the same item decides.
  const sure = item({ uris: [regex, { uri: "https://example.test", match: null }] });
  assert.deepEqual(await ask([sure]), ok(login(null)));
  for (const context of [
    { equivalentDomains: "unavailable", defaultMatch: 0 },
    { equivalentDomains: [], defaultMatch: "unavailable" },
  ])
    assert.deepEqual(await ask([item()], {}, context), unsupported);
  const equivalent = { equivalentDomains: [["example.test", "bank.test"]], defaultMatch: 0 };
  const other = item({ uris: [{ uri: "https://bank.test", match: null }] });
  assert.deepEqual(await ask([other], {}, equivalent), ok(login(null)));
  assert.deepEqual(await ask([other]), none);
  // More addresses than the matcher reads.
  assert.deepEqual(await ask([item({ uris: Array(1001).fill(regex) })]), unsupported);
});

test("Only the named fields come along, and only as text", async () => {
  const fields = [
    text("branch", "001"),
    hidden("pin", "1234"),
    text("empty", ""),
    text("unset", null),
    text("twice", "a"),
    hidden("twice", "b"),
    { name: "flag", value: "true", type: 2 },
    { name: "linked", value: null, type: 3 },
    hidden("__proto__", "own"),
    { ...hidden("seed", "JBSWY3DPEHPK3PXP"), code: true },
    { ...text("otherseed", "JBSWY3DPEHPK3PXP"), code: true },
  ];
  const get = (...names) => ask([item({ fields })], { fields: names });
  assert.deepEqual(await get(), ok(login(null)));
  assert.deepEqual(
    await get("pin", "branch"),
    ok(login(null, { fields: { pin: "1234", branch: "001" } })),
  );
  const own = await get("__proto__");
  assert.deepEqual(Object.entries(own.logins[0].fields), [["__proto__", "own"]]);
  for (const name of ["empty", "unset", "Branch"])
    assert.deepEqual(await get("pin", name), { status: "missing", field: name });
  for (const name of ["twice", "flag", "linked", "seed", "otherseed"])
    assert.deepEqual(await get("pin", name), unsupported);
  // The mark itself has to be one plain text field.
  for (const mark of [
    [kogane("a"), kogane("b")],
    [hidden("kogane", "a")],
    [{ ...kogane("JBSWY3DPEHPK3PXP"), code: true }],
    [{ name: "kogane", value: null, type: 3 }],
  ])
    assert.deepEqual(await ask([item({ fields: mark })]), unsupported);
  // The caller decides what it needs of these.
  assert.deepEqual(
    await ask([item({ username: null, password: "" })]),
    ok(login(null, { username: null, password: null })),
  );
});

test("A request outside the agreed form is refused", () => {
  const full = { url, fields: ["pin"], name: "main" };
  assert.deepEqual(loginRequest(full), { ...full, many: false });
  assert.deepEqual(loginRequest({ url }), { url, fields: [], many: false, name: null });
  for (const wrong of [
    undefined,
    null,
    {},
    { url: "http://bank.example.test/" },
    { url: "bank.example.test" },
    { url: "https://bank.example.test" },
    { url: "https://BANK.example.test/login" },
    { url: "https:/bank.example.test/login" },
    { url: " " + url },
    { url: url + "?a b" },
    { url: "https://user@bank.example.test/" },
    { url, other: true },
    { url, fields: "pin" },
    { url, fields: ["pin", "pin"] },
    { url, fields: [""] },
    { url, fields: [1] },
    { url, fields: Array.from({ length: 17 }, (_, index) => "field" + index) },
    { url, many: "true" },
    { url, name: "" },
    { url, name: "main", many: true },
  ])
    assert.equal(loginRequest(wrong), undefined, JSON.stringify(wrong));
});

test("Vault opens only the logins of the personal vault, and no more than it can", async () => {
  const selection = { op: "logins" };
  await compare("org", async ({ prepared, enrollment }) => {
    const personal = prepared.ciphers.filter(({ organizationId }) => !organizationId);
    assert.ok(personal.length < prepared.ciphers.length);
    const opened = await openProvider(openSnapshot, prepared, enrollment, selection);
    const own = personal.filter(({ type }) => type === 1).map(({ id }) => id);
    assert.deepEqual(
      opened.items.map(({ id }) => id),
      own,
    );
    opened.close();
  });
  await compare("v1", async ({ prepared, enrollment }) => {
    let calls = 0;
    const opener = (...args) => (calls++, openSnapshot(...args));
    const many = repeatCipher(prepared, 2001);
    await assert.rejects(openProvider(opener, many, enrollment, selection), /unavailable/u);
    assert.equal(calls, 0);
  });
});

const page = "https://synthetic.example.test/login";
for (const name of ["v1", "v2"])
  test("A login comes from one confirmed read of the account, " + name, (t) =>
    compare(name, async ({ prepared, enrollment }) => {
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
      const [template] = prepared.ciphers;
      const { cipher } = await client
        .vault()
        .ciphers()
        .encrypt({
          id: template.id,
          collectionIds: [],
          name: "Bank",
          type: 1,
          login: { ...builtin, uris: [{ uri: page }] },
          fields: [text("kogane", "main"), hidden("pin", "1234")],
          favorite: false,
          reprompt: 0,
          organizationUseTotp: false,
          edit: true,
          viewPassword: true,
          creationDate: template.creationDate,
          revisionDate: template.revisionDate,
        });
      const { key, name: label, notes, data, fields, login: saved } = cipher;
      const record = { type: 1, key, name: label, notes, data, fields, login: saved };
      const account = await open(t, name, enrollment, (sync) => {
        Object.assign(
          sync.ciphers[0],
          JSON.parse(JSON.stringify(record, (_, value) => value ?? null)),
        );
      });
      const { all, sync, raw } = account;
      const request = loginRequest({ url: page, fields: ["pin"] });
      const expected = ok(login("main", { fields: { pin: "1234" } }));
      let confirmed = 0;
      const source = {
        ...all.source,
        lost: async () => false,
        async confirm(...args) {
          confirmed++;
          return await all.source.confirm(...args);
        },
      };
      const read = (rest = {}) => readLogin({ ...all, source: { ...source, ...rest } }, request);
      assert.deepEqual(await read(), expected);
      assert.ok(confirmed > 0);
      const refused = { message: "unavailable" };
      // Neither a login nor a reason leaves without the last confirmation.
      confirmed = 0;
      await read();
      const reads = confirmed;
      let seen = 0;
      const failing = async (...args) => ++seen < reads && (await all.source.confirm(...args));
      await assert.rejects(read({ confirm: failing }), refused);
      raw.ciphers[0].deletedDate = raw.ciphers[0].revisionDate;
      assert.deepEqual(await read(), none);
      raw.ciphers[0].deletedDate = null;
      raw.ciphers[0].organizationId = "80000000-0000-4000-8000-000000000001";
      await assert.rejects(read(), refused);
      raw.ciphers[0].organizationId = null;
      assert.deepEqual(await read(), expected);

      const { store } = all;
      assert.equal(await disconnected(store, source), false);
      assert.equal(await disconnected(store, { lost: async () => true }), true);
      store.revoke(sync.id);
      assert.equal(await disconnected(store, source), true);
      await assert.rejects(pull(sync.store, crypto.randomUUID()), refused);
    }),
  );
