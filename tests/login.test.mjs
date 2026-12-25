import assert from "node:assert/strict";
import { test } from "node:test";
import { pull } from "../workers/sync/session.mjs";
import { collect, disconnected, loginRequest, readLogin } from "../workers/vault/login.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { openProvider } from "../workers/provider.mjs";
import { open } from "./changes.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { loginRecord } from "./records.mjs";
import { compare } from "./setup.mjs";

const url = "https://bank.example.test/login";
const text = (name, value) => ({ name, value, type: 0 });
const hidden = (name, value) => ({ name, value, type: 1 });
// The IDs differ in the last character only.
const [worker, other] = ["1", "2"].map((digit) => "0".repeat(31) + digit);
const released = (...ids) => text("kogane", ids.join(","));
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
  collect(provider(items, context), loginRequest({ url, ...input }), worker);
// An item that the owner released to the asking Worker.
const own = ({ fields = [], ...patch } = {}) =>
  item({ fields: [released(worker), ...fields], ...patch });
const login = (rest = {}) => ({ ...builtin, fields: {}, ...rest });
const ok = (...logins) => ({ status: "ok", logins });
const none = { status: "none" };
const unsupported = { status: "unsupported" };

test("A Worker gets every login for its page that is released to it, and no other", async () => {
  const elsewhere = [{ uri: "https://other.test", match: null }];
  const others = [
    item(),
    item({ fields: [released(other)] }),
    item({ fields: [text("Kogane", worker)] }),
    own({ uris: elsewhere }),
    own({ inactive: true }),
    own({ type: 2, uris: [] }),
    own({ uris: [] }),
    own({ uris: [{ uri: "androidapp://test.example", match: null }] }),
    own({ uris: [{ uri: "https://example.test", match: 5 }] }),
    // Not for this page, so its mistake does not matter here.
    item({ uris: elsewhere, fields: [released("main")] }),
  ];
  assert.deepEqual(await ask([]), none);
  assert.deepEqual(await ask(others), none);
  assert.deepEqual(await ask([...others, own()]), ok(login()));
  const [a, b] = ["a", "b"].map((username) => own({ username }));
  const both = ok(login({ username: "a" }), login({ username: "b" }));
  assert.deepEqual(await ask([a, ...others, b]), both);
  for (const ids of [
    [other, worker],
    [other, " " + worker + "\n"],
  ])
    assert.deepEqual(await ask([item({ fields: [released(...ids)] })]), ok(login()));
});

test("A mark that names no Worker stops the answer", async () => {
  for (const mark of [
    [released("main")],
    [released("")],
    [text("kogane", null)],
    [released(worker.slice(1))],
    [released(worker + "0")],
    [released(worker, "")],
    [released(worker.slice(0, 16) + " " + worker.slice(16))],
    [released("A".repeat(32))],
    [released("worker:" + worker)],
    [released(worker), released(worker)],
    [hidden("kogane", worker)],
    [{ ...released(worker), code: true }],
    [{ name: "kogane", value: null, type: 3 }],
  ]) {
    const wrong = { fields: mark };
    assert.deepEqual(await ask([own(), item(wrong)]), unsupported);
    // This one may be for any page, so it must not stop them all.
    assert.deepEqual(await ask([own(), item({ ...wrong, uris: [regex] })]), ok(login()));
    assert.deepEqual(await ask([item({ ...wrong, uris: [regex] })]), none);
  }
});

test("Vault runs no pattern and guesses no setting", async () => {
  const possible = { uris: [regex] };
  assert.deepEqual(await ask([own(possible)]), unsupported);
  assert.deepEqual(await ask([own(), own(possible)]), unsupported);
  assert.deepEqual(await ask([own(), item(possible)]), ok(login()));
  assert.deepEqual(await ask([item({ ...possible, fields: [released(other)] })]), none);
  // Another URI of the same item decides.
  const sure = own({ uris: [regex, { uri: "https://example.test", match: null }] });
  assert.deepEqual(await ask([sure]), ok(login()));
  for (const context of [
    { equivalentDomains: "unavailable", defaultMatch: 0 },
    { equivalentDomains: [], defaultMatch: "unavailable" },
  ])
    assert.deepEqual(await ask([own()], {}, context), unsupported);
  const equivalent = { equivalentDomains: [["example.test", "bank.test"]], defaultMatch: 0 };
  const bank = own({ uris: [{ uri: "https://bank.test", match: null }] });
  assert.deepEqual(await ask([bank], {}, equivalent), ok(login()));
  assert.deepEqual(await ask([bank]), none);
  // More addresses than the matcher reads.
  assert.deepEqual(await ask([own({ uris: Array(1001).fill(regex) })]), unsupported);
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
  const get = (...names) => ask([own({ fields })], { fields: names });
  assert.deepEqual(await get(), ok(login()));
  assert.deepEqual(
    await get("pin", "branch"),
    ok(login({ fields: { pin: "1234", branch: "001" } })),
  );
  const odd = await get("__proto__");
  assert.deepEqual(Object.entries(odd.logins[0].fields), [["__proto__", "own"]]);
  for (const name of ["empty", "unset", "Branch"])
    assert.deepEqual(await get("pin", name), { status: "missing", field: name });
  for (const name of ["twice", "flag", "linked", "seed", "otherseed"])
    assert.deepEqual(await get("pin", name), unsupported);
  // One item without the field stops the others too.
  assert.deepEqual(await ask([own({ fields }), own()], { fields: ["pin"] }), {
    status: "missing",
    field: "pin",
  });
  // The caller decides what it needs of these.
  assert.deepEqual(
    await ask([own({ username: null, password: "" })]),
    ok(login({ username: null, password: null })),
  );
});

test("A request outside the agreed form is refused", () => {
  const full = { url, fields: ["pin"] };
  assert.deepEqual(loginRequest(full), full);
  assert.deepEqual(loginRequest({ url }), { url, fields: [] });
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
    { url, many: true },
    { url, name: "main" },
    { url, fields: ["kogane"] },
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
      const record = await loginRecord(prepared, enrollment, {
        login: { ...builtin, uris: [{ uri: page }] },
        fields: [released(worker), hidden("pin", "1234")],
      });
      const account = await open(t, name, enrollment, (sync) => {
        Object.assign(sync.ciphers[0], record);
      });
      const { all, sync, raw } = account;
      const request = loginRequest({ url: page, fields: ["pin"] });
      const expected = ok(login({ fields: { pin: "1234" } }));
      let confirmed = 0;
      const source = {
        ...all.source,
        lost: async () => false,
        async confirm(...args) {
          confirmed++;
          return await all.source.confirm(...args);
        },
      };
      const read = (rest = {}, caller = worker) =>
        readLogin({ ...all, source: { ...source, ...rest } }, request, caller);
      assert.deepEqual(await read(), expected);
      assert.ok(confirmed > 0);
      assert.deepEqual(await read({}, other), none);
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
