import assert from "node:assert/strict";
import { test } from "node:test";
import { collect, loginRequest, readLogin, sign, signRequest } from "../workers/vault/login.mjs";
import { openSnapshot } from "../.build/bw_client.js";
import { loginWorkers, mark as field } from "../workers/login-workers.mjs";
import { openProvider } from "../workers/provider.mjs";
import { open } from "./changes.mjs";
import { origin, page, repeatCipher, rp, snapshot } from "./fixtures.mjs";
import { loginRecord, passkeyRecord } from "./records.mjs";
import { compare } from "./setup.mjs";
import { checkAssertion, encode, request as options } from "./webauthn.mjs";

const url = "https://bank.example.test/login";
const text = (name, value) => ({ name, value, type: 0 });
const hidden = (name, value) => ({ name, value, type: 1 });
// The aliases differ in the last character only.
const [worker, other] = ["bank-1", "bank-2"];
const as = (alias) => ({ alias, listed: [worker, other] });
const released = (...entries) => text(field, entries.join(","));
const regex = { uri: "bank", match: 4 };

const withPassword = (id) => id + "+username+password";
const [username, password] = ["user", "secret"];
const builtin = { username, password };
function item(patch = {}) {
  const uris = [{ uri: "https://example.test", match: null }];
  const id = crypto.randomUUID();
  const rest = { fields: [], credentials: [], totp: null };
  return { id, type: 1, inactive: false, uris, ...rest, ...builtin, ...patch };
}
// Shows what the WASM module shows: which values exist, but not the values.
function provider(items, uriContext = { equivalentDomains: [], defaultMatch: 0 }) {
  return {
    uriContext,
    items: items.map((saved) => ({
      ...saved,
      username: Boolean(saved.username),
      password: Boolean(saved.password),
      totp: Boolean(saved.totp),
      fields: saved.fields.map(({ value: _value, code = false, ...field }) => ({ ...field, code })),
    })),
    opened: {
      async field(id, slot, code) {
        const saved = items.find((entry) => entry.id === id);
        assert.equal(code, slot === "login.totp-code");
        if (code) {
          if (saved.totp === "broken") throw new Error("provider-refused");
          return JSON.stringify({
            kind: "otp",
            value: saved.totp,
            period: 30,
            validUntilMs: 30_000,
          });
        }
        const [group, name] = slot.split(".");
        // A custom field without a value reads as an empty one.
        const value = group === "login" ? saved[name] : (saved.fields[name].value ?? "");
        if (typeof value !== "string") throw new Error("provider-refused");
        return JSON.stringify({ kind: "text", value });
      },
      signAssertion: async () => new Uint8Array([1, 2, 3]),
    },
  };
}
const ask = (items, input = {}, context = undefined) =>
  collect(provider(items, context), loginRequest({ url, ...input }), as(worker));
// An item with a password that the owner released to the asking Worker.
const own = ({ fields = [], also = "", ...patch } = {}) =>
  item({ fields: [released(withPassword(worker) + also), ...fields], ...patch });
const login = (rest = {}) => ({ ...builtin, fields: {}, ...rest });
const ok = (...logins) => ({ status: "ok", logins });
const none = { status: "none" };
const unsupported = { status: "unsupported" };

test("A Worker gets every login for its page that is released to it, and no other", async () => {
  const elsewhere = [{ uri: "https://other.test", match: null }];
  const others = [
    item(),
    item({ fields: [released(withPassword(other))] }),
    item({ fields: [text("Recludat", withPassword(worker))] }),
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
  for (const mark of [
    [other + "+totp", withPassword(worker)],
    [withPassword(other), " " + worker + " + username+ password\n"],
  ])
    assert.deepEqual(await ask([item({ fields: [released(...mark)] })]), ok(login()));
});

// This one may be for any page, so it must not stop them all.
async function possible(fields) {
  const wrong = item({ fields, uris: [regex] });
  assert.deepEqual(await ask([own(), wrong]), ok(login()));
  assert.deepEqual(await ask([wrong]), none);
}

test("A mistake that names the asking Worker stops its answer", async () => {
  for (const mark of [
    [released(worker)],
    [released(other + "+totp", worker)],
    [released("worker:" + worker)],
    [released(worker + ":password")],
    [released("password+" + worker)],
    [released(worker + "+")],
    [released(worker + "++password")],
    [released(worker + "+password+password")],
    [released(worker + "+recludat")],
    [released(worker + "+recludat=x")],
    [released(worker + "+card=")],
    [released(worker + "+=x")],
    [released(worker + "+password=x")],
    [released(worker + "+passkey=x")],
    [released(worker + "+card=a+card=b")],
    [released(worker + "+card+card=b")],
    [released(worker + "+totp", withPassword(worker))],
    // A comma that belongs to a release, or one that is missing.
    [released(worker + "+username", "password")],
    [released(worker + "+password+card=a", "b", withPassword(other))],
    [released(withPassword(worker), "")],
    [released(other + "+username", worker + "+username", "password")],
    [released(withPassword(other) + " " + withPassword(worker))],
    [released(withPassword(other) + "\n" + withPassword(worker))],
    [released(other + "+card=main " + withPassword(worker))],
    [released(worker + "+username+card=main " + withPassword(other))],
    [released(worker + "+pin\n" + withPassword(other))],
    [released(withPassword(worker)), released(withPassword(worker))],
    [released(withPassword(other)), released(withPassword(worker))],
    [hidden(field, withPassword(worker))],
  ]) {
    assert.deepEqual(await ask([own(), item({ fields: mark })]), unsupported);
    assert.deepEqual(await ask([item({ fields: mark })]), unsupported);
    await possible(mark);
  }
  // An alias in the wrong letter case still names its Worker.
  for (const entry of [released, (value) => hidden(field, value)]) {
    const wrong = item({ fields: [entry(withPassword(worker.toUpperCase()))] });
    assert.deepEqual(await ask([own(), wrong]), unsupported);
  }
});

test("A mistake that may be for any Worker counts only if nothing else answers", async () => {
  const signer = item({ fields: [released(worker + "+passkey")] });
  for (const mark of [
    [released("main")],
    [released("main+username")],
    [released(worker + "0")],
    [released(worker + "0+username")],
    [released(worker.slice(1))],
    [released(worker.slice(0, 3) + " " + worker.slice(3))],
    // An ID is no alias.
    [released("0".repeat(32) + "+username")],
    [released(withPassword(other), "")],
    [released(withPassword(other)), released(withPassword(other))],
    [hidden(field, withPassword(other))],
    [hidden(field, null)],
    [{ ...released(withPassword(worker)), code: true }],
    [{ name: field, value: "true", type: 2 }],
    [{ name: field, value: null, type: 3 }],
  ]) {
    const wrong = item({ fields: mark });
    assert.deepEqual(await ask([wrong]), unsupported);
    assert.deepEqual(await ask([item(), wrong, signer]), unsupported);
    assert.deepEqual(await ask([own(), wrong]), ok(login()));
    // It hides no other reason.
    const missing = { status: "missing", field: "pin" };
    assert.deepEqual(await ask([own({ also: "+pin" }), wrong]), missing);
    await possible(mark);
  }
  // The rest of the same field still counts.
  for (const ids of [
    ["main", withPassword(worker)],
    [other + "+card=a", "b", withPassword(worker)],
    [withPassword(worker), other + "+card=a", "b"],
    // A Worker that is not listed yet, or no longer, stops no other.
    [withPassword(worker), "main+username"],
    [withPassword(worker), "main+site=" + worker],
    ["main+username", withPassword(worker)],
  ]) {
    const fields = [released(...ids)];
    assert.deepEqual(await ask([item({ fields })]), ok(login()));
    assert.deepEqual(await ask([item({ fields, uris: [regex] })]), unsupported);
  }
});

test("A mistake in the entry of another Worker changes nothing", async () => {
  for (const wrong of ["", "+", "+recludat", "+card=", "+password=x", "+totp+totp"]) {
    const entry = other + wrong;
    assert.deepEqual(await ask([item({ fields: [released(entry)] })]), none);
    const both = item({ fields: [released(entry, withPassword(worker))] });
    assert.deepEqual(await ask([both]), ok(login()));
    const asked = loginRequest({ url });
    assert.deepEqual(await collect(provider([both]), asked, as(other)), unsupported);
  }
  const twice = item({ fields: [released(withPassword(other), other, withPassword(worker))] });
  assert.deepEqual(await ask([twice]), ok(login()));
});

test("A cleared mark releases nothing and is no mistake", async () => {
  for (const value of [null, ""]) {
    const cleared = item({ fields: [text(field, value)] });
    assert.deepEqual(await ask([cleared]), none);
    assert.deepEqual(await ask([cleared, own()]), ok(login()));
  }
});

test("Vault runs no pattern and guesses no setting", async () => {
  const possible = { uris: [regex] };
  assert.deepEqual(await ask([own(possible)]), unsupported);
  assert.deepEqual(await ask([own(), own(possible)]), unsupported);
  assert.deepEqual(await ask([own(), item(possible)]), ok(login()));
  assert.deepEqual(
    await ask([item({ ...possible, fields: [released(withPassword(other))] })]),
    none,
  );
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

test("Accounts on hosts of one domain can be told apart", async () => {
  const totp = "123456";
  const at = (site, match, also = "") => ({
    totp,
    username: site,
    uris: [{ uri: `https://${site}.example.test/`, match }],
    fields: [released(worker + "+username+totp" + also)],
  });
  const on = (site, items) => ask(items.map(item), { url: `https://${site}.example.test/` });
  const code = { value: totp, validUntilMs: 30_000 };
  const answer = (site, fields = {}) => ({ username: site, totp: code, fields });
  const named = ["one", "two"].map((site) => at(site, null, "+site=" + site));
  const both = ok(answer("one", { site: "one" }), answer("two", { site: "two" }));
  for (const site of ["one", "two"]) assert.deepEqual(await on(site, named), both);
  // With a host rule, an item without a code stops only its own page.
  const [one, two] = ["one", "two"].map((site) => at(site, 1));
  const hosts = [one, { ...two, totp: null }];
  assert.deepEqual(await on("one", hosts), ok(answer("one")));
  assert.deepEqual(await on("two", hosts), { status: "missing", field: "totp" });
  assert.deepEqual(await on("three", hosts), none);
});

test("The item alone says what comes along, and it must be there", async () => {
  const fields = [
    text("branch", "001"),
    hidden("pin", "1234"),
    text("two words", "a b"),
    text("empty", ""),
    text("unset", null),
    text("twice", "a"),
    hidden("twice", "b"),
    { name: "flag", value: "true", type: 2 },
    { name: "linked", value: null, type: 3 },
    hidden("__proto__", "own"),
    hidden("password", "field"),
    { ...hidden("seed", "JBSWY3DPEHPK3PXP"), code: true },
    { ...text("otherseed", "JBSWY3DPEHPK3PXP"), code: true },
  ];
  const get = (names = [], patch = {}) =>
    ask([item({ fields: [released([worker, ...names].join("+")), ...fields], ...patch })]);
  const totp = { value: "123456", validUntilMs: 30_000 };
  assert.deepEqual(await get(["username"]), ok({ username, fields: {} }));
  // The name of a part never means a field.
  assert.deepEqual(await get(["password"], { totp: "123456" }), ok({ password, fields: {} }));
  assert.deepEqual(await get(["totp"], { totp: "123456" }), ok({ totp, fields: {} }));
  assert.deepEqual(await get(["branch"]), ok({ fields: { branch: "001" } }));
  // The mark can carry a text of its own, which wins over a field.
  const fixed = { card: "card-abc", note: "a=b c", branch: "2" };
  assert.deepEqual(
    await get(["password", "card=card-abc", " note = a=b c ", "branch=2", "pin"]),
    ok({ password, fields: { ...fixed, pin: "1234" } }),
  );
  assert.deepEqual(await get(["card"]), { status: "missing", field: "card" });
  assert.deepEqual(await get(["passkey", "card=main"]), ok({ fields: { card: "main" } }));
  // Only a signature uses a passkey.
  assert.deepEqual(await get(["passkey"]), none);
  assert.deepEqual(await get(["passkey", "username"]), ok({ username, fields: {} }));
  const signer = item({ fields: [released(worker + "+passkey")] });
  assert.deepEqual(await ask([signer, own()]), ok(login()));
  assert.deepEqual(
    await get(["pin", "password", "two words", "username", "branch", "totp"], { totp: "123456" }),
    ok(login({ totp, fields: { pin: "1234", "two words": "a b", branch: "001" } })),
  );
  const odd = await get(["__proto__"]);
  assert.deepEqual(Object.entries(odd.logins[0].fields), [["__proto__", "own"]]);
  for (const name of ["empty", "unset", "Branch", "totp"])
    assert.deepEqual(await get(["pin", name]), { status: "missing", field: name });
  for (const field of ["username", "password"])
    for (const value of [null, ""])
      assert.deepEqual(await get([field], { [field]: value }), { status: "missing", field });
  for (const name of ["twice", "flag", "linked", "seed", "otherseed"])
    assert.deepEqual(await get(["pin", name]), unsupported);
  assert.deepEqual(await get(["totp"], { totp: "broken" }), unsupported);
  // One item without the field stops the others too.
  const pin = { also: "+pin" };
  assert.deepEqual(await ask([own({ ...pin, fields }), own(pin)]), {
    status: "missing",
    field: "pin",
  });
});

const binding = {
  connectionId: "10000000-0000-4000-8000-000000000001",
  userId: "20000000-0000-4000-8000-000000000001",
  snapshotId: snapshot,
};
const credential = (patch = {}) => ({
  credentialId: crypto.randomUUID(),
  keyType: "public-key",
  keyAlgorithm: "ECDSA",
  keyCurve: "P-256",
  rpId: "example.test",
  userHandle: "AQID",
  userName: null,
  counter: "0",
  discoverable: "true",
  ...patch,
});
const asId = (value) => encode(Buffer.from(value.replaceAll("-", ""), "hex"));
test("Vault signs with the one released passkey that fits, and with no other", async () => {
  const site = { ...options, rpId: "example.test" };
  const signed = (items, patch = {}) =>
    sign(provider(items), signRequest({ url }, { ...site, ...patch }), as(worker), binding);
  const held = (mark, ...credentials) => item({ fields: [released(mark)], credentials });
  const [one, two] = [credential(), credential()];
  const mine = worker + "+passkey";
  const { status, assertion } = await signed([held(mine, one)]);
  assert.equal(status, "ok");
  assert.deepEqual(Object.keys(assertion).toSorted(), [
    "authenticatorData",
    "clientDataJSON",
    "credentialId",
    "signature",
    "userHandle",
  ]);
  assert.equal(assertion.credentialId, asId(one.credentialId));
  const client = JSON.parse(Buffer.from(assertion.clientDataJSON, "base64url"));
  assert.equal(client.origin, new URL(url).origin);
  assert.equal((await signed([held(mine + "+card=main+username", one)])).status, "ok");
  // A password, another Worker or another page releases no passkey.
  for (const items of [
    [],
    [held(worker + "+username", one)],
    [held(withPassword(worker), one)],
    [held(other + "+passkey", one)],
    [{ ...held(mine, one), uris: [{ uri: "https://other.test", match: null }] }],
  ])
    assert.deepEqual(await signed(items), none);
  assert.deepEqual(await signed([held(mine)]), { status: "missing", field: "passkey" });
  // A mistake counts as for a login.
  assert.deepEqual(await signed([held(mine, one), held(worker, two)]), unsupported);
  assert.deepEqual(await signed([held("main+passkey", one)]), unsupported);
  assert.equal((await signed([held(mine, one), held("main+passkey", two)])).status, "ok");
  for (const items of [
    [held(mine, one, two)],
    [held(mine, one), held(mine, two)],
    [held(mine, credential({ counter: "1" }))],
    [held(mine, credential({ keyCurve: "P-384" }))],
    [{ ...held(mine, one), uris: [regex] }],
  ])
    assert.deepEqual(await signed(items), unsupported);
  // The site names the account.
  const allowCredentials = [{ type: "public-key", id: asId(two.credentialId) }];
  const named = await signed([held(mine, one), held(mine, two)], { allowCredentials });
  assert.equal(named.assertion.credentialId, asId(two.credentialId));
  for (const items of [
    [held(mine, one)],
    [held(mine, credential({ rpId: "bank.example.test" }))],
    [held(mine, credential({ discoverable: "false" }))],
  ])
    assert.deepEqual(
      await signed(items, items[0].credentials[0] === one ? { allowCredentials } : {}),
      {
        status: "refused",
      },
    );
});

test("Vault takes only options that a browser would answer for the page", () => {
  const site = { ...options, rpId: "example.test" };
  assert.equal(signRequest({ url }, site).scope.origin, "https://bank.example.test");
  assert.equal(signRequest({ url }, { ...site, rpId: undefined }).scope.rpId, "bank.example.test");
  const transports = ["internal"];
  const allowCredentials = [{ type: "public-key", id: "AQID", transports }];
  assert.ok(signRequest({ url }, { ...site, mediation: "required", allowCredentials }));
  for (const patch of [
    { rpId: "other.test" },
    { rpId: "test" },
    { rpId: "www.bank.example.test" },
    { challenge: "short" },
    { challenge: new Uint8Array(32) },
    { allowCredentials: undefined },
    { mediation: "conditional" },
    { uiMode: "immediate" },
    { hints: [] },
    { origin: "https://bank.example.test" },
    { extensions: {} },
  ])
    assert.equal(signRequest({ url }, { ...site, ...patch }), undefined, JSON.stringify(patch));
  for (const wrong of [undefined, null, "x"]) assert.equal(signRequest({ url }, wrong), undefined);
  assert.equal(signRequest({ url: "http://bank.example.test/" }, site), undefined);
});

test("The setting names each Worker once, with an alias that is no part of a release", () => {
  const [one, two] = ["a", "0"].map((digit) => digit.repeat(32));
  for (const nobody of ["", "none"]) assert.deepEqual([...loginWorkers(nobody)], []);
  assert.deepEqual(
    [...loginWorkers(`vpass=${one},chat-2=${two}`)],
    [
      ["vpass", one],
      ["chat-2", two],
    ],
  );
  for (const wrong of [
    one,
    "vpass",
    "vpass=",
    "=" + one,
    `vpass=${one},`,
    `vpass=${one}=${two}`,
    `vpass=${one}, chat=${two}`,
    `vpass=${one},vpass=${two}`,
    `vpass=${one},chat=${one}`,
    `vpass=${one.toUpperCase()}`,
    `Vpass=${one}`,
    `2chat=${one}`,
    `${"a".repeat(33)}=${one}`,
    // These mean something else in an item.
    `${one}=${two}`,
    `password=${one}`,
    `recludat=${one}`,
  ])
    assert.throws(() => loginWorkers(wrong), { message: "unavailable" }, wrong);
});

test("A request outside the agreed form is refused", () => {
  assert.deepEqual(loginRequest({ url }), { url });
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
    { url, fields: ["pin"] },
    { url, many: true },
    { url, name: "main" },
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

for (const name of ["v1", "v2"])
  test("A login comes from one confirmed read of the account, " + name, (t) =>
    compare(name, async ({ prepared, enrollment }) => {
      const record = await loginRecord(prepared, enrollment, {
        login: { ...builtin, uris: [{ uri: page }] },
        fields: [released(withPassword(worker) + "+pin"), hidden("pin", "1234")],
      });
      const account = await open(t, name, enrollment, (sync) => {
        Object.assign(sync.ciphers[0], record);
      });
      const { all, sync, raw } = account;
      const request = loginRequest({ url: page });
      const expected = ok(login({ fields: { pin: "1234" } }));
      const read = (caller = worker, deps = all) => readLogin(deps, collect, request, as(caller));
      assert.deepEqual(await read(), expected);
      assert.deepEqual(await read(other), none);
      const refused = { message: "unavailable" };
      // Neither a login nor a reason leaves once the state no longer holds.
      const ended = {
        ...all,
        account: {
          use: (run) => all.account.use(run),
          confirm: () => {
            throw new Error("private diagnostic");
          },
        },
      };
      for (const caller of [worker, other])
        await assert.rejects(read(caller, ended), { message: "private diagnostic" });
      raw.ciphers[0].deletedDate = raw.ciphers[0].revisionDate;
      assert.deepEqual(await read(), none);
      raw.ciphers[0].deletedDate = null;
      raw.ciphers[0].organizationId = "80000000-0000-4000-8000-000000000001";
      await assert.rejects(read(), refused);
      raw.ciphers[0].organizationId = null;
      assert.deepEqual(await read(), expected);

      assert.equal(await all.account.lost(), false);
      assert.ok(all.account.revoke(sync.id));
      assert.equal(await all.account.lost(), true);
      await assert.rejects(read(), refused);
    }),
  );

test("A released passkey signs from one confirmed read of the account", (t) =>
  compare("uri-passkey", async ({ enrollment }) => {
    const record = passkeyRecord(enrollment, { ...builtin, mark: worker + "+passkey" });
    const { all } = await open(t, "v1", enrollment, (sync) => {
      Object.assign(sync.ciphers[0], record);
    });
    const read = (answer, request, caller = worker) => readLogin(all, answer, request, as(caller));
    const request = signRequest({ url: page }, options);
    assert.deepEqual([request.scope.origin, request.scope.rpId], [origin, rp]);
    const { status, assertion } = await read(sign, request);
    assert.equal(status, "ok");
    checkAssertion(assertion, assertion);
    assert.deepEqual(await read(sign, request, other), none);
    // The passkey releases no login.
    assert.deepEqual(await read(collect, { url: page }), none);
    // A revocation while it signs withholds the signature.
    const revoked = (...args) => {
      all.account.revoke(all.store.status().id);
      return sign(...args);
    };
    await assert.rejects(read(revoked, request), { message: "unavailable" });
  }));
