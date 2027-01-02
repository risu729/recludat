import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { fidoPrivateKey } from "pateat/packages/bitwarden/src/__fixtures__/crypto";
import { openSnapshot } from "../.build/bw_client.js";
import { createBitwardenAccountMapper } from "../packages/provider/src/account.ts";
import { cipherFieldEvidence } from "../packages/provider/src/field-evidence.ts";
import { admitAccount, openCatalog, openProvider } from "../workers/provider.mjs";
import { manage } from "../workers/vault/management.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { now, page, prepare, rawFixture, repeatCipher, rp } from "./fixtures.mjs";
import { localValue } from "./local.mjs";
import { setupSnapshot } from "./managed.mjs";
import { compare } from "./setup.mjs";

const folders = { op: "folders", offset: 0, snapshot: null };
const firstPage = { ...folders, op: "search", filter: {} };
const detail = (id, snapshot = null, totp = false) => ({ op: "item", id, snapshot, totp });
const unavailable = /^Error: unavailable$/u;
const clock = () => now;

// The versions of an item have their own tests with the overwrites.
function reader({ access }) {
  return async (request) => {
    const reply = await manage(access, request, clock);
    return request.op === "item" ? { ...reply, history: { versions: [], more: false } } : reply;
  };
}

// Opens every item first, as the first read of an enrollment does.
async function service(data, enrollment, snapshotId) {
  const fixture = await setupSnapshot(data, enrollment, snapshotId);
  const provider = await openProvider(openSnapshot, fixture.state.data, enrollment);
  provider.close();
  return { ...fixture, read: reader(fixture) };
}

// Only encrypt synthetic values with the existing public test fixture.
function seal(enrollment, text) {
  const key = Uint8Array.fromBase64(enrollment.userKey);
  try {
    return nodeSdk.PureCrypto.symmetric_encrypt_string(text, key);
  } finally {
    key.fill(0);
  }
}

function exclude(value, forbidden) {
  const output = JSON.stringify(value);
  for (const key of forbidden) assert.ok(!output.includes(key), "Protected data in response");
}

test("Management and the MCP reader agree on visible login data and opt-in codes", () =>
  compare("uri-totp", async ({ prepared, enrollment, local }) => {
    const cipher = prepared.ciphers[0];
    const source = local.items[0];
    const { id } = cipher;
    const url = page + "?client=sample&mode=signup#demo";
    cipher.login.uris.push({ uri: seal(enrollment, url), uriChecksum: null, match: 3 });
    cipher.login.uris.push({
      uri: seal(enrollment, "otpauth://totp/demo?secret=ignored"),
      uriChecksum: null,
      match: 3,
    });
    cipher.notes = seal(enrollment, "Visible note");
    cipher.attachments = [
      {
        id: "synthetic-attachment",
        url: "https://files.invalid/temporary-link",
        fileName: seal(enrollment, "Attachment label"),
        size: "16",
        key: null,
      },
    ];
    cipher.passwordHistory = [
      { password: seal(enrollment, "History sentinel"), lastUsedDate: cipher.revisionDate },
    ];
    cipher.fields.push(
      { name: null, type: 3, linkedId: 100, value: cipher.login.password },
      { name: null, type: 0, linkedId: null, value: cipher.login.totp },
      { name: null, type: 0, linkedId: null, value: seal(enrollment, "STEAM://ignored") },
      {
        name: null,
        type: 0,
        linkedId: null,
        value: seal(enrollment, "otpauth://totp/demo?SECRET=redacted"),
      },
      { name: null, type: 0, linkedId: 101, value: cipher.login.password },
    );
    const api = await service(prepared, enrollment);
    const result = await readTool("search_items", { query: rp }, api.read, clock);
    assert.equal(result.items.length, 1);
    assert.equal(result.unsupportedCount, 0);
    assert.equal(result.complete, true);
    const [row] = result.items;
    assert.equal(row.username, source.login.username);
    assert.equal(row.hasTotp, true);
    assert.deepEqual(row.hosts, [rp]);
    assert.equal(row.kind, "login");
    exclude(result, ["client=sample", "Visible note"]);
    const { snapshot } = result;
    assert.match(snapshot, /^[a-f0-9]{64}$/u);
    const { item } = await readTool("get_item", { id, snapshot }, api.read, clock);
    assert.equal(item.notes, "Visible note");
    assert.equal(item.totp, null);
    assert.deepEqual(item.uris.slice(1), [
      { uri: url, match: "exact" },
      { uri: null, match: "exact" },
    ]);
    assert.equal(item.uris[0].uri, page);
    const readable = item.fields.filter((f) => "value" in f);
    assert.deepEqual(
      readable.map((f) => f.type),
      ["text", "boolean", "linked"],
    );
    assert.equal(readable[0].value, source.fields[0].value);
    assert.equal(readable[1].value, source.fields[2].value === "true");
    // Every other field is named with its length alone.
    const password = source.login.password.length;
    const lengths = [
      source.fields[1].value.length,
      password,
      source.login.totp.length,
      "STEAM://ignored".length,
      "otpauth://totp/demo?SECRET=redacted".length,
      password,
    ];
    assert.deepEqual(
      item.fields.filter((f) => !("value" in f)).map((f) => f.hidden.length),
      lengths,
    );
    assert.equal(item.fields.length, readable.length + lengths.length);
    assert.equal(item.hidden.password.length, password);
    assert.equal(item.hidden.totp.length, source.login.totp.length);
    assert.deepEqual(item.attachments, [{ fileName: "Attachment label", size: 16 }]);
    const [earlier] = item.passwordHistory;
    assert.equal(earlier.field, null);
    assert.deepEqual(earlier.hidden, {
      length: "History sentinel".length,
      characters: ["lowercase", "uppercase", "space"],
    });
    assert.deepEqual(readable[2], {
      type: "linked",
      name: null,
      linkedId: 100,
      value: source.login.username,
    });
    const withCode = await readTool("get_item", { id, totp: true }, api.read, clock);
    const expected = localValue(source, prepared, "login.totp-code", true);
    assert.equal(withCode.item.totp.period, expected.period);
    assert.equal(withCode.item.totp.validUntilMs, expected.validUntilMs);
    assert.ok(withCode.item.totp.value === expected.value);
    exclude(
      [result, item, withCode],
      [
        source.login.password,
        source.login.totp,
        source.fields[1].value,
        "History sentinel",
        "synthetic-attachment",
        "temporary-link",
        "STEAM://",
        "otpauth://",
        enrollment.userKey,
      ],
    );
  }));

test("Management snapshots cannot redeem a Pateat field or expand unbounded links", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const cipher = prepared.ciphers[0];
    const selection = { op: "item", item: cipher.id, totp: false, nowMs: now };
    const projection = await openProvider(openSnapshot, prepared, enrollment, selection);
    try {
      await assert.rejects(projection.opened.field(cipher.id, "login.password", false, now));
    } finally {
      projection.close();
    }
    cipher.login.username = seal(enrollment, "x".repeat(80_000));
    cipher.fields = Array.from({ length: 30 }, () => ({
      name: null,
      type: 3,
      linkedId: 100,
      value: null,
    }));
    const api = await service(prepared, enrollment);
    assert.equal((await api.read(firstPage)).total, 1);
    // The private provider enforces the limit before the RPC response is serialized.
    await assert.rejects(openProvider(openSnapshot, prepared, enrollment, selection));
    await assert.rejects(api.read(detail(cipher.id)), unavailable);
  }));

test("Only safe links, public card details, identity numbers and secure notes are projected", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const encode = (text) => seal(enrollment, text);
    const linked = (linkedId) => ({
      linkedId,
      type: 3,
      name: null,
      value: encode("Ignored alias"),
    });
    const data = repeatCipher(prepared, 3);
    const [note, card, identity] = data.ciphers;
    for (const row of data.ciphers) row.login = null;
    Object.assign(note, {
      type: 2,
      secureNote: { type: 0 },
      notes: encode("Plain note"),
      fields: [{ name: null, type: 0, linkedId: null, value: encode("Custom text") }, linked(100)],
    });
    Object.assign(card, {
      type: 3,
      card: {
        cardholderName: encode("Sample Owner"),
        expMonth: encode("02"),
        expYear: encode("2032"),
        brand: encode("Example"),
        number: encode("4111 1122-3344 1234"),
        code: encode("Security sentinel"),
      },
      fields: [100, 300, 301, 302, 303, 304, 305, 412].map(linked),
    });
    Object.assign(identity, {
      type: 4,
      identity: {
        title: encode("Dr"),
        firstName: encode("Test"),
        lastName: encode("Person"),
        ssn: encode("ID-1"),
        passportNumber: encode("ID-2"),
        licenseNumber: encode("ID-3"),
        email: encode("person@example.test"),
      },
      fields: [100, 101, 305, 412, 414, 415, 418].map(linked),
    });
    const api = await service(data, enrollment);
    const details = [];
    for (const row of data.ciphers) {
      const { item } = await readTool("get_item", { id: row.id, totp: true }, api.read, clock);
      assert.equal(item.totp, null);
      assert.equal(item.hasTotp, false);
      details.push(item);
    }
    const [n, c, i] = details;
    assert.equal(n.notes, "Plain note");
    assert.deepEqual(n.fields, [
      { name: null, type: "text", value: "Custom text" },
      { name: null, type: "linked", linkedId: 100, hidden: null },
    ]);
    assert.deepEqual(c.card, {
      cardholderName: "Sample Owner",
      expMonth: "02",
      expYear: "2032",
      brand: "Example",
    });
    assert.deepEqual(c.cardNumber, { first6: "411111", last4: "1234" });
    assert.deepEqual([n.cardNumber, i.cardNumber], [null, null]);
    const secret = {
      number: { length: 19, characters: ["digits", "symbols", "space"] },
      code: { length: 17, characters: ["lowercase", "uppercase", "space"] },
    };
    assert.deepEqual(c.hidden, secret);
    assert.deepEqual([n.hidden, i.hidden], [{}, {}]);
    assert.deepEqual(
      c.fields.map((f) => [f.linkedId, f.value ?? f.hidden]),
      [
        [100, null],
        [300, "Sample Owner"],
        [301, "02"],
        [302, "2032"],
        [303, secret.code],
        [304, "Example"],
        [305, secret.number],
        [412, null],
      ],
    );
    assert.equal(i.identity.email, "person@example.test");
    assert.equal(i.identity.ssn, "ID-1");
    assert.equal(i.identity.passportNumber, "ID-2");
    assert.equal(i.identity.licenseNumber, "ID-3");
    assert.deepEqual(
      i.fields.flatMap((f) => f.value ?? []),
      ["ID-1", "ID-2", "ID-3", "Dr Test Person"],
    );
    exclude(details, ["Ignored alias", "112233", "4111 ", "Security sentinel"]);
  }));

test("Vault releases at most six leading and four trailing digits of a whole card number", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const digits = "4123456789012345678";
    const cut = (length) => digits.slice(0, length);
    const cases = [
      [cut(19), { first6: "412345", last4: "5678" }],
      [cut(16), { first6: "412345", last4: "2345" }],
      [cut(15), { first6: "412345", last4: "1234" }],
      [cut(14), { first6: "412345", last4: "0123" }],
      [" 4123 4567-8901 23 ", { first6: "412345", last4: "0123" }],
      [cut(13), { first6: null, last4: "9012" }],
      [cut(12), { first6: null, last4: "8901" }],
      [cut(11), null],
      [digits + "9", null],
      ["2345", null],
      ["**** **** **** 2345", null],
      ["4123x56789012345", null],
      ["４１２３４５６７８９０１２３４５", null],
      ["", null],
      [null, null],
    ];
    const data = repeatCipher(prepared, cases.length);
    const expected = new Map();
    for (const [index, [number, parts]] of cases.entries()) {
      const row = data.ciphers[index];
      expected.set(row.id, parts);
      Object.assign(row, {
        type: 3,
        login: null,
        fields: null,
        card: {
          cardholderName: null,
          expMonth: null,
          expYear: null,
          brand: null,
          number: number === null ? null : seal(enrollment, number),
          code: null,
        },
      });
    }
    const api = await service(data, enrollment);
    const { items } = await readTool("search_items", { kind: "card" }, api.read, clock);
    assert.equal(items.length, cases.length);
    for (const row of items) assert.deepEqual(row.cardNumber, expected.get(row.id));
    for (const { id } of [data.ciphers[1], data.ciphers[5], data.ciphers[7]]) {
      const { item } = await readTool("get_item", { id }, api.read, clock);
      assert.deepEqual(item.cardNumber, expected.get(id));
      exclude(item, ["456789", "4567890"]);
    }
  }));

test("Only public passkey labels reach management", () =>
  compare("uri-passkey", async ({ prepared, enrollment, remote }) => {
    const api = await service(prepared, enrollment);
    const { item } = await readTool("get_item", { id: prepared.ciphers[0].id }, api.read, clock);
    assert.equal(item.passkeys.length, 1);
    const [entry] = item.passkeys;
    assert.equal(entry.rpId, rp);
    assert.equal(entry.userName, remote.items[0].credentials[0].userName);
    assert.deepEqual(Object.keys(entry).sort(), [
      "creationDate",
      "rpId",
      "rpName",
      "userDisplayName",
      "userName",
    ]);
    exclude(item, [fidoPrivateKey, "keyValue", "credentialId", "userHandle"]);
  }));

test("A hidden value shows its length and kinds of characters and nothing else", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const [cipher] = prepared.ciphers;
    const cases = [
      ["1234", 4, ["digits"]],
      ["aB1!", 4, ["lowercase", "uppercase", "digits", "symbols"]],
      ["!1Ba", 4, ["lowercase", "uppercase", "digits", "symbols"]],
      ["暗証 番号", 5, ["space", "other"]],
      ["😀é\t", 3, ["other"]],
      ["", null],
      [null, null],
    ];
    const encode = (text) => (text === null ? null : seal(enrollment, text));
    cipher.fields = cases.map(([value], index) => ({
      name: encode("Field " + index),
      type: 1,
      linkedId: null,
      value: encode(value),
    }));
    // The password itself, and links to it and to values a login cannot have.
    cipher.login.password = encode("aB1!");
    for (const linkedId of [101, 303, 400])
      cipher.fields.push({ name: null, type: 3, linkedId, value: encode("stale") });
    const old = (text) => ({ password: encode(text), lastUsedDate: cipher.revisionDate });
    cipher.passwordHistory = ["Field 0: 98765", "Field 9: 98765", "Field 0:98765"].map(old);
    // An entry of another key cannot be opened.
    const other = nodeSdk.PureCrypto.make_user_key_aes256_cbc_hmac();
    const unreadable = nodeSdk.PureCrypto.symmetric_encrypt_string("x", other);
    cipher.passwordHistory.push({ ...old("x"), password: unreadable });
    const api = await service(prepared, enrollment);
    const { item } = await readTool("get_item", { id: cipher.id }, api.read, clock);
    const expected = cases.map(([, length, characters]) =>
      length === null ? null : { length, characters },
    );
    assert.deepEqual(
      item.fields.map((field) => field.hidden),
      [...expected, expected[1], null, null],
    );
    assert.deepEqual(item.hidden.password, expected[1]);
    assert.deepEqual(
      item.passwordHistory.map(({ field, hidden }) => [field, hidden.length]),
      [
        ["Field 0", 5],
        [null, 14],
        [null, 13],
        [null, null],
      ],
    );
    exclude(item, ["1234", "aB1!", "!1Ba", "暗証", "98765", "stale", "Field 9"]);
  }));

test("Search reads what get_item shows and ignores every hidden or secret value", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const original = seal(enrollment, "original");
    const marker = "needle";
    const changed = seal(enrollment, marker);
    const cipher = prepared.ciphers[0];
    cipher.notes = original;
    cipher.fields = [0, 1].map((type) => ({
      name: seal(enrollment, "Place"),
      type,
      value: original,
      linkedId: null,
    }));
    const url = (value) => seal(enrollment, "https://" + rp + "/path?key=" + value);
    cipher.login.uris.push({ uri: url("original"), uriChecksum: null, match: 3 });
    for (const [where, update] of [
      [null, () => {}],
      [
        "notes",
        (item) => {
          item.notes = changed;
        },
      ],
      [
        "uri",
        (item) => {
          item.login.uris.at(-1).uri = url(marker);
        },
      ],
      [
        "field",
        (item) => {
          item.fields[0].value = changed;
        },
      ],
      [
        null,
        (item) => {
          item.fields[1].value = changed;
        },
      ],
      [
        "field",
        (item) => {
          item.fields.push({ name: changed, type: 1, linkedId: null, value: changed });
        },
      ],
      [
        "field",
        (item) => {
          item.fields.push({ name: changed, type: 3, linkedId: 101, value: changed });
        },
      ],
      [
        null,
        (item) => {
          item.login.password = changed;
        },
      ],
      [
        null,
        (item) => {
          item.login.totp = changed;
        },
      ],
      [
        null,
        (item) => {
          item.passwordHistory = [{ password: changed, lastUsedDate: item.revisionDate }];
        },
      ],
    ]) {
      const data = structuredClone(prepared);
      update(data.ciphers[0]);
      const api = await service(data, enrollment);
      const search = async (input) =>
        (await readTool("search_items", input, api.read, clock)).items;
      assert.equal((await search({ query: rp })).length, 1);
      for (const input of [
        { query: marker },
        { queryMode: "allTerms", query: rp + " " + marker },
      ]) {
        const rows = await search(input);
        assert.deepEqual(
          rows.map((row) => row.matches.map((hit) => hit.in)),
          where ? [[where]] : [],
        );
      }
      const place = await search({ fields: [{ name: "place", value: marker }] });
      const [first, ...others] = data.ciphers[0].fields;
      assert.equal(place.length, first.value === changed ? 1 : 0);
      const missing = await search({ fields: [{ name: marker, match: "missing" }] });
      assert.equal(missing.length, others.some(({ name }) => name === changed) ? 0 : 1);
    }
  }));

test("A search withholds a field with URL credentials or an authenticator key but finds its name", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const user = ["owner", "needle"].join(":") + "@";
    const nothing = { length: null, characters: null };
    const key = { length: 31, characters: ["lowercase", "uppercase", "symbols"] };
    for (const [value, hidden] of [
      ["https://" + user + "link.example.test/", nothing],
      // These hosts are not valid, so not every parser sees the credentials.
      ["https:/" + user + "xn--a.test/", nothing],
      ["https:\\\\" + user + "xn--a.test/", nothing],
      ["otpauth://totp/needle?secret=AB", key],
    ]) {
      const data = structuredClone(prepared);
      data.ciphers[0].fields = [
        { name: seal(enrollment, "Link"), type: 0, linkedId: null, value: seal(enrollment, value) },
      ];
      const api = await service(data, enrollment);
      const search = async (input) =>
        (await readTool("search_items", input, api.read, clock)).items;
      for (const input of [
        { query: "needle" },
        { query: "owner" },
        { fields: [{ name: "link", value: "needle" }] },
        { fields: [{ name: "link", match: "missing" }] },
      ])
        assert.deepEqual(await search(input), [], value);
      const [row, ...others] = await search({ fields: [{ name: "link" }] });
      assert.equal(others.length, 0);
      assert.deepEqual(row.fields, [{ type: "text", name: "Link", hidden }]);
    }
  }));

test("One unusual item does not stop a search of the others", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const encode = (text) => seal(enrollment, text);
    const data = repeatCipher(prepared, 3);
    const [odd, links, plain] = data.ciphers;
    const field = (type, value, linkedId = null) => ({
      name: encode("Place"),
      type,
      value,
      linkedId,
    });
    odd.fields = [field(2, encode("neither")), field(2, encode("true"), 100)];
    links.login.username = encode("x".repeat(20_000));
    links.fields = [100, 100].map((linkedId) => field(3, null, linkedId));
    plain.fields = [field(0, encode("Kyoto"))];
    const api = await service(data, enrollment);
    const fields = [{ name: "Place" }];
    const { items } = await readTool("search_items", { fields }, api.read, clock);
    assert.deepEqual(
      items.map((row) => row.fields.map(({ value }) => value?.length ?? value)),
      [[null, true], [300, null], [5]],
    );
    // Neither does it stop the read of the item itself.
    const { item } = await readTool("get_item", { id: odd.id }, api.read, clock);
    assert.deepEqual(
      item.fields.map(({ type, value }) => [type, value]),
      [
        ["boolean", null],
        ["boolean", true],
      ],
    );
  }));

test("One call searches the whole vault, and a continuation needs the same snapshot", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const data = repeatCipher(prepared, 129);
    for (const cipher of data.ciphers) cipher.favorite = false;
    const last = data.ciphers.at(-1);
    last.favorite = true;
    last.name = seal(enrollment, "Travel");
    const api = await service(data, enrollment);
    const filters = { queryMode: "allTerms", query: "travel " + rp, favorite: true };
    const result = await readTool("search_items", filters, api.read, clock);
    assert.equal(result.nextOffset, null);
    assert.equal(result.complete, true);
    assert.deepEqual(
      result.items.map((row) => row.id),
      [last.id],
    );
    const first = await readTool("search_items", { query: rp }, api.read, clock);
    assert.deepEqual([first.items.length, first.nextOffset, first.complete], [100, 100, false]);
    const { snapshot } = first;
    const rest = { query: rp, offset: 100, snapshot };
    const second = await readTool("search_items", rest, api.read, clock);
    assert.deepEqual([second.items.length, second.nextOffset, second.complete], [29, null, true]);
    assert.equal(new Set([...first.items, ...second.items].map((row) => row.id)).size, 129);
    const refreshed = await service(data, enrollment, "50000000-0000-4000-8000-000000000002");
    await assert.rejects(readTool("search_items", rest, refreshed.read, clock), unavailable);
  }));

test("Browse whole snapshots and personal folders with a pinned continuation", () =>
  compare("v1", async ({ prepared, enrollment, local }) => {
    const data = repeatCipher(structuredClone(prepared), 65);
    const [first] = data.ciphers;
    data.encryptedMetadata.folders = data.ciphers.map(({ name, revisionDate }, i) => ({
      id: "70000000-0000-4000-8000-" + String(i + 1).padStart(12, "0"),
      name,
      revisionDate,
    }));
    first.folderId = data.encryptedMetadata.folders[0].id;
    first.deletedDate = first.revisionDate;
    data.ciphers[1].archivedDate = first.revisionDate;
    const api = await service(data, enrollment);
    const all = { ...firstPage, filter: { state: "all", limit: 64 } };
    const records = await api.read(all);
    const { snapshot } = records;
    assert.equal(records.total, 65);
    assert.deepEqual(
      records.items.map((row) => row.id),
      data.ciphers.slice(0, 64).map((row) => row.id),
    );
    assert.equal(records.next, 64);
    assert.equal(records.items[0].state, "trash");
    assert.equal(records.items[1].state, "archived");
    assert.equal(records.items[0].folderId, first.folderId);
    const continuation = await api.read({ ...all, offset: 64, snapshot });
    assert.equal(continuation.items.length, 1);
    assert.equal(continuation.items[0].id, data.ciphers.at(-1).id);
    const match = await readTool(
      "search_items",
      { state: "trash", folderId: first.folderId },
      api.read,
      clock,
    );
    assert.equal(match.items.length, 1);
    assert.equal(match.nextOffset, null);
    assert.equal(match.complete, true);
    const page1 = await readTool("list_folders", {}, api.read, clock);
    assert.equal(page1.snapshot, snapshot);
    assert.equal(page1.folders.length, 64);
    assert.equal(page1.folders[0].name, local.items[0].name);
    assert.equal(page1.nextOffset, 64);
    const page2 = await readTool("list_folders", { offset: 64, snapshot }, api.read, clock);
    assert.equal(page2.nextOffset, null);
    assert.equal(page2.complete, true);
    assert.deepEqual(
      page2.folders.map((entry) => entry.id),
      [data.encryptedMetadata.folders.at(-1).id],
    );
    for (const request of [firstPage, folders]) {
      for (const page of [
        { offset: 64, snapshot: null },
        { offset: 64, snapshot: "0".repeat(64) },
        { offset: 65, snapshot },
      ])
        await assert.rejects(api.read({ ...request, ...page }), unavailable);
    }
    const empty = await service({ ...prepared, ciphers: [] }, enrollment);
    for (const request of [firstPage, folders]) {
      const result = await empty.read(request);
      assert.equal(result.total, 0);
      assert.deepEqual(result.items, []);
    }
  }));

test("Ambiguous folder identities and unreadable names cannot yield an incomplete page", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const { id, name, revisionDate } = prepared.ciphers[0];
    const entry = { id, name, revisionDate };
    const metadata = prepared.encryptedMetadata;
    metadata.folders = [entry, { ...entry, id: id.toUpperCase() }];
    const conflict = await service(prepared, enrollment);
    await assert.rejects(conflict.read(folders), unavailable);
    // The SDK otherwise reports a failed folder name as an empty label.
    metadata.folders = [{ ...entry, name: name.replace(/^2\..{2}/u, "2.DF") }];
    const corrupt = await service(prepared, enrollment);
    await assert.rejects(corrupt.read(folders), unavailable);
  }));

test("Organization and collection controls restrict opt-in codes", () =>
  compare("org", async ({ prepared, enrollment }) => {
    const cipher = prepared.ciphers[0];
    const { id, organizationId, name } = cipher;
    const group = {
      id: "70000000-0000-4000-8000-000000000007",
      name,
      organizationId,
      hidePasswords: false,
      readOnly: true,
      manage: false,
      type: 0,
    };
    // Use this fixture's synthetic organization-encrypted text as the
    // test input for the SDK's permissive, bare-key code generator.
    cipher.login.totp = cipher.login.username;
    cipher.collectionIds = [group.id];
    cipher.organizationUseTotp = true;
    prepared.encryptedMetadata.collections = [group];
    const inspect = async (data) => {
      const api = await service(data, enrollment);
      const available = (await api.read(firstPage)).items[0].hasTotp;
      const { item } = await api.read(detail(id, null, true));
      assert.equal(item.hasTotp, available);
      return item;
    };
    const allowed = await inspect(prepared);
    assert.ok(allowed.hasTotp && /^[0-9]{6}$/u.test(allowed.totp.value));
    for (const change of [
      (row) => {
        row.organizationUseTotp = false;
      },
      (row) => {
        row.viewPassword = false;
      },
      (row) => {
        row.collectionIds = [];
      },
      (row) => {
        row.collectionIds.push(crypto.randomUUID());
      },
      (_row, collection) => {
        collection.hidePasswords = true;
      },
      (_row, collection) => {
        collection.organizationId = crypto.randomUUID();
      },
    ]) {
      const data = structuredClone(prepared);
      change(data.ciphers[0], data.encryptedMetadata.collections[0]);
      const item = await inspect(data);
      assert.equal(item.hasTotp, false);
      assert.equal(item.totp, null);
    }
  }));

test("Inactive and protected logins withhold codes; a code cannot outlive final confirmation", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const data = repeatCipher(prepared, 4);
    const [active, deleted, archived, restricted] = data.ciphers;
    deleted.deletedDate = active.revisionDate;
    archived.archivedDate = active.revisionDate;
    restricted.viewPassword = false;
    const api = await service(data, enrollment);
    for (const cipher of [deleted, archived, restricted]) {
      const { item } = await api.read(detail(cipher.id, null, true));
      assert.equal(item.totp, null);
      assert.equal(item.hasTotp, false);
    }
    // An organization can hide the values from this user as well.
    const { item: protectedItem } = await readTool(
      "get_item",
      { id: restricted.id },
      api.read,
      clock,
    );
    const unknown = { length: null, characters: null };
    assert.deepEqual(protectedItem.hidden, { password: unknown, totp: unknown });
    assert.deepEqual(protectedItem.fields.find(({ type }) => type === "hidden").hidden, unknown);
    const request = detail(active.id, null, true);
    const valid = await api.read(request);
    let instant = now;
    const confirm = () => {
      instant = valid.item.totp.validUntilMs;
    };
    const access = { ...api.access, confirm };
    await assert.rejects(
      manage(access, request, () => instant),
      unavailable,
    );
  }));

test("Only the fixed read vocabulary is accepted, with no caller-selected account or generation", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const api = await service(prepared, enrollment);
    const { id } = prepared.ciphers[0];
    const { snapshot } = await api.read(firstPage);
    for (const bad of [
      null,
      { op: "folders", offset: 0 },
      { ...firstPage, op: "catalog" },
      { ...firstPage, userId: api.account.userId },
      { ...firstPage, connectionId: api.account.connectionId },
      { ...firstPage, offset: -1 },
      { ...firstPage, offset: 0.5 },
      { ...firstPage, offset: 10000 },
      { ...firstPage, snapshot: "" },
      { ...firstPage, op: "items" },
      { ...firstPage, filter: undefined },
      { ...firstPage, filter: { hidden: true } },
      { ...folders, filter: {} },
      { op: "field", item: id, slot: "login.password", code: false },
      { ...detail(id), op: "assertion" },
      { ...detail(id), slot: "login.password" },
      { ...detail(id), totp: 1 },
      { ...detail(id), nowMs: now },
      { ...detail(id), includeHidden: true },
      detail(crypto.randomUUID(), snapshot),
      detail(id, "0".repeat(64)),
      detail(id, api.stamp.snapshotId),
    ])
      await assert.rejects(api.read(bad), unavailable);
  }));

test("An answer from a state that no longer holds is withheld", () =>
  compare("uri-totp", async ({ prepared, enrollment }) => {
    const { access, revoke } = await setupSnapshot(prepared, enrollment);
    const read = (request, confirm = access.confirm) =>
      manage({ ...access, confirm }, request, clock);
    const { snapshot } = await read(firstPage);
    const query = detail(prepared.ciphers[0].id, snapshot, true);
    await assert.rejects(
      read(query, () => {
        throw new Error("private diagnostic");
      }),
      unavailable,
    );
    assert.equal((await read(query)).snapshot, snapshot);
    revoke();
    for (const request of [firstPage, folders, query])
      await assert.rejects(read(request), unavailable);
  }));

// An account with items of an unknown type, which only the tools can read.
async function managementOnly(prepared, enrollment) {
  const fixture = await setupSnapshot(prepared, enrollment);
  const provider = await openProvider(openSnapshot, prepared, enrollment, {
    op: "verify-management",
  });
  try {
    assert.equal(provider.securityVersion, enrollment.metadata.securityVersion);
    assert.equal(provider.opened, undefined);
    assert.equal(provider.items, undefined);
  } finally {
    provider.close();
  }
  return { ...fixture, read: reader(fixture) };
}

test("Mixed and unsupported-only envelopes visibly report every omitted type, including on the last page", () =>
  compare("v1", async ({ enrollment }) => {
    const raw = rawFixture("v1");
    raw.sync = repeatCipher(raw.sync, 65);
    const upstream = prepare(raw);
    assert.deepEqual(upstream.unavailableItems, []);
    const opaque = seal(enrollment, "Unsupported example");
    const types = [
      [5, { sshKey: { privateKey: opaque, publicKey: opaque, fingerprint: opaque } }],
      [6, { bankAccount: { bankName: opaque, accountNumber: opaque } }],
      [7, { driversLicense: { licenseNumber: opaque } }],
      [8, { passport: { passportNumber: opaque } }],
      [99, { unknown: opaque }],
    ];
    const unknown = types.map(([type, contents]) => ({
      object: "cipherDetails",
      id: "a0000000-0000-4000-8000-" + String(type).padStart(12, "0"),
      name: opaque,
      organizationId: null,
      folderId: null,
      type,
      ...contents,
    }));
    // A server that omits these records cannot be detected. Only the
    // received envelope can supply the distinction between these cases.
    raw.sync.ciphers.push(...unknown);
    const prepared = prepare(raw);
    assert.deepEqual(prepared.ciphers, upstream.ciphers);
    assert.deepEqual(
      prepared.unavailableItems,
      unknown.map(({ id }) => ({ itemId: id, reason: "unsupported-cipher-type" })),
    );
    exclude(prepared, [opaque, "Unsupported example"]);
    const unaffected = await managementOnly(upstream, enrollment);
    const before = await readTool("search_items", {}, unaffected.read);
    assert.equal(before.coverage, "received-envelope");
    assert.equal(before.unsupportedCount, 0);

    // Pateat cannot treat a partial account as the complete set of available
    // sign-in choices.
    const { client } = await setupSnapshot(prepared, enrollment);
    await assert.rejects(client.catalog(), unavailable);
    await assert.rejects(openProvider(openSnapshot, prepared, enrollment), unavailable);
    for (const op of ["catalog", "field", "assertion"]) {
      await assert.rejects(
        openProvider(openSnapshot, prepared, enrollment, {
          op,
          offset: 0,
          item: prepared.ciphers[0].id,
        }),
        unavailable,
      );
    }
    const api = await managementOnly(prepared, enrollment);
    const first = await readTool("search_items", { limit: 64 }, api.read);
    const { snapshot } = first;
    assert.equal(first.nextOffset, 64);
    assert.equal(first.items.length, 64);
    const last = await readTool("search_items", { offset: 64, snapshot }, api.read);
    assert.equal(last.items.length, 1);
    assert.equal(last.nextOffset, null);
    const noMatch = await readTool(
      "search_items",
      { query: "not present", offset: 64, snapshot },
      api.read,
    );
    assert.deepEqual(noMatch.items, []);
    const item = await readTool("get_item", { id: last.items[0].id, snapshot }, api.read);
    const list = await readTool("list_folders", { snapshot }, api.read);
    for (const result of [first, last, noMatch, item, list]) {
      assert.equal(result.coverage, "received-envelope");
      assert.equal(result.unsupportedCount, types.length);
      assert.equal(result.complete, false);
      exclude(result, [opaque, "Unsupported example", ...unknown.map(({ id }) => id)]);
    }
    for (const { id } of unknown) {
      await assert.rejects(readTool("get_item", { id, snapshot }, api.read), unavailable);
    }

    raw.sync.ciphers = unknown;
    const none = await managementOnly(prepare(raw), enrollment);
    const empty = await readTool("search_items", {}, none.read);
    assert.equal(empty.unsupportedCount, types.length);
    assert.deepEqual(empty.items, []);
    assert.equal(empty.nextOffset, null);
    assert.equal(empty.complete, false);
  }));

// Items of the four newer types, as the provider returns them.
function newerItems(enrollment) {
  const sealed = (values) =>
    Object.fromEntries(
      Object.entries(values).map(([name, text]) => [name, seal(enrollment, text)]),
    );
  const contents = [
    ["sshKey", { privateKey: "Sentinel-1", publicKey: "ssh-rsa A", keyFingerprint: "SHA256:B" }],
    ["bankAccount", { bankName: "Kyoto Bank", accountNumber: "1234567", pin: "9753", iban: "" }],
    ["driversLicense", { licenseNumber: "L-42", dateOfBirth: "1990-02-28" }],
    ["passport", { givenName: "Example", passportNumber: "TK0", expirationDate: "2030-01-31" }],
  ];
  return contents.map(([kind, values], index) => ({
    ...rawFixture("v1").sync.ciphers[0],
    id: "a0000000-0000-4000-8000-00000000000" + (index + 5),
    type: index + 5,
    name: seal(enrollment, kind),
    login: null,
    fields: [],
    data: null,
    [kind]: sealed(values),
  }));
}
const newerTypes = (raw) => prepare(raw, createBitwardenAccountMapper, { newerTypes: true });

test("SSH keys, bank accounts, licenses and passports are read like the other types", () =>
  compare("v1", async ({ enrollment }) => {
    const raw = rawFixture("v1");
    const items = newerItems(enrollment);
    raw.sync.ciphers.push(...items);
    const prepared = newerTypes(raw);
    assert.deepEqual(prepared.unavailableItems, []);
    const api = await managementOnly(prepared, enrollment);
    const all = await readTool("search_items", {}, api.read);
    assert.equal(all.complete, true);
    assert.deepEqual(
      all.items.slice(1).map(({ kind }) => kind),
      ["sshKey", "bankAccount", "driversLicense", "passport"],
    );
    const get = async (index) =>
      (await readTool("get_item", { id: items[index].id }, api.read, clock)).item;
    const [ssh, bank, license, passport] = [await get(0), await get(1), await get(2), await get(3)];
    assert.deepEqual(ssh.sshKey, { publicKey: "ssh-rsa A", fingerprint: "SHA256:B" });
    assert.deepEqual(ssh.hidden, {
      privateKey: { length: 10, characters: ["lowercase", "uppercase", "digits", "symbols"] },
    });
    assert.equal(bank.bankAccount.bankName, "Kyoto Bank");
    assert.equal(bank.bankAccount.accountNumber, "1234567");
    assert.equal(bank.bankAccount.iban, null);
    assert.deepEqual(bank.hidden, { pin: { length: 4, characters: ["digits"] } });
    assert.equal(license.driversLicense.dateOfBirth, "1990-02-28");
    assert.equal(passport.passport.expirationDate, "2030-01-31");
    assert.deepEqual([license.hidden, passport.hidden], [{}, {}]);
    for (const item of [ssh, bank, license, passport]) {
      assert.deepEqual(item.unreadable, []);
      const own = ["card", "identity", "sshKey", "bankAccount", "driversLicense", "passport"];
      assert.deepEqual(
        own.filter((kind) => item[kind] !== null),
        [item.kind],
      );
    }
    const search = async (query) => (await readTool("search_items", { query }, api.read)).items;
    const [hit] = await search("kyoto");
    assert.equal(hit.id, items[1].id);
    assert.deepEqual(hit.matches, [{ in: "bankAccount", name: "bankName", value: "Kyoto Bank" }]);
    assert.equal((await readTool("search_items", { kind: "passport" }, api.read)).items.length, 1);
    // A secret takes no part in a search.
    for (const secret of ["9753", "Sentinel-1"]) assert.deepEqual(await search(secret), []);
    exclude([all, ssh, bank], ["9753", "Sentinel-1"]);

    // The provider also repeats the content in one text.
    for (const item of raw.sync.ciphers.slice(1)) {
      const kind = ["sshKey", "bankAccount", "driversLicense", "passport"][item.type - 5];
      item.data = JSON.stringify({ name: item.name, ...item[kind] });
    }
    assert.deepEqual(newerTypes(raw), prepared);
    for (const item of raw.sync.ciphers.slice(1))
      for (const kind of ["sshKey", "bankAccount", "driversLicense", "passport"]) item[kind] = null;
    assert.deepEqual(newerTypes(raw), prepared);
  }));

test("A value of a newer type that cannot be opened is reported, and Pateat never sees the type", () =>
  compare("v1", async ({ enrollment }) => {
    const raw = rawFixture("v1");
    const items = newerItems(enrollment);
    const [ssh, bank, license, passport] = items;
    const broken = (text) => text.replace(/^2\..{2}/u, "2.DF");
    bank.bankAccount.bankName = broken(bank.bankAccount.bankName);
    bank.bankAccount.pin = broken(bank.bankAccount.pin);
    license.driversLicense.issueDate = seal(enrollment, "28 February 2020");
    // One item that cannot be admitted or opened leaves the others readable.
    ssh.sshKey.publicKey = broken(ssh.sshKey.publicKey);
    passport.passport.surname = "not encrypted";
    raw.sync.ciphers.push(...items);
    const prepared = newerTypes(raw);
    assert.deepEqual(prepared.unavailableItems, [
      { itemId: passport.id, reason: "unsupported-cipher-type" },
    ]);
    const api = await managementOnly(prepared, enrollment);
    const get = async ({ id }) => (await readTool("get_item", { id }, api.read, clock)).item;
    const account = await get(bank);
    assert.deepEqual(account.unreadable, ["bankName"]);
    assert.equal(account.bankAccount.bankName, null);
    assert.equal(account.bankAccount.accountNumber, "1234567");
    assert.deepEqual(account.hidden.pin, { length: null, characters: null });
    assert.deepEqual((await get(license)).unreadable, ["issueDate"]);
    const listed = await readTool("search_items", {}, api.read);
    assert.equal(listed.unsupportedCount, 2);
    assert.deepEqual(
      listed.items.map(({ kind }) => kind),
      ["login", "bankAccount", "driversLicense"],
    );
    await assert.rejects(readTool("get_item", { id: ssh.id }, api.read), unavailable);

    raw.sync.ciphers.pop();
    const whole = newerTypes(raw);
    // Items that the catalog leaves out stand before and between the others.
    const [own, unopened, ...rest] = whole.ciphers;
    const other = { ...own, id: passport.id, revisionDate: "2024-02-29T00:00:00Z", fields: [] };
    whole.ciphers = [unopened, own, ...rest, other];
    const { pages } = await openCatalog(openSnapshot, whole, enrollment);
    const [{ total, items: shown }] = pages;
    assert.deepEqual([pages.length, total], [1, 2]);
    assert.deepEqual(
      shown.map(({ id, type, evidence, revisionDate }) => ({ id, type, evidence, revisionDate })),
      await Promise.all(
        [own, other].map(async (cipher) => ({
          id: cipher.id,
          type: 1,
          ...(await cipherFieldEvidence(cipher)),
        })),
      ),
    );
  }));

test("An account is admitted once for the profile that it was received with", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const { profile } = enrollment;
    const list = { op: "folders", offset: 0 };
    const data = admitAccount(prepared, profile);
    assert.deepEqual(data, prepared);
    // Nothing but the admitted object itself is taken without another look.
    const spoil = (account) => Object.assign(account, { coverage: "other" });
    await assert.rejects(openProvider(openSnapshot, spoil({ ...data }), enrollment, list));
    const other = { ...enrollment, profile: { ...profile, connectionId: crypto.randomUUID() } };
    await assert.rejects(openProvider(openSnapshot, data, other, list));
    (await openProvider(openSnapshot, spoil(data), enrollment, list)).close();
    assert.throws(() => admitAccount(data, profile));
    const unknown = { ...enrollment, profile: undefined };
    await assert.rejects(openProvider(openSnapshot, spoil({ ...data }), unknown, list));
  }));

test("A read of values opens an item once, when it gives the value", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const [{ id }] = prepared.ciphers;
    for (const selection of [
      { op: "field", item: id },
      { op: "fields", items: [id] },
    ]) {
      const provider = await openProvider(openSnapshot, prepared, enrollment, selection);
      assert.deepEqual(provider.items, []);
      assert.ok(await provider.opened.field(id, "login.password", false, now));
      await assert.rejects(provider.opened.copy(JSON.stringify(prepared.ciphers[0])));
      provider.close();
    }
  }));

test("Unsupported type markers do not excuse malformed or over-limit snapshots", () =>
  compare("v1", async ({ prepared, enrollment }) => {
    const marker = {
      itemId: "a0000000-0000-4000-8000-000000000007",
      reason: "unsupported-cipher-type",
    };
    const bad = [
      ...["unknown-organization", "malformed-item", "unsupported-item"].map((reason) => [
        { ...marker, reason },
      ]),
      [{ ...marker, itemId: prepared.ciphers[0].id.toUpperCase() }],
      [marker, { ...marker, itemId: marker.itemId.toUpperCase() }],
      [{ ...marker, sshKey: {} }],
      Array.from({ length: 10_000 }, (_, index) => ({
        ...marker,
        itemId: "a0000000-0000-4000-8000-" + String(index).padStart(12, "0"),
      })),
    ];
    for (const unavailableItems of bad) {
      const data = { ...prepared, unavailableItems };
      for (const selection of [
        { op: "verify-management" },
        firstPage,
        folders,
        { op: "item", item: data.ciphers[0].id, totp: false, nowMs: 0 },
      ]) {
        await assert.rejects(openProvider(openSnapshot, data, enrollment, selection), unavailable);
      }
    }
    const corrupt = repeatCipher(prepared, 65);
    corrupt.unavailableItems.push(marker);
    const last = corrupt.ciphers.at(-1);
    last.name = last.name.replace(/^2\..{2}/u, "2.DF");
    await assert.rejects(managementOnly(corrupt, enrollment));
  }));
