import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { Miniflare, Log, LogLevel } from "miniflare";
import { serve } from "../workers/mcp/server.mjs";
import { changeTool } from "../workers/mcp/change.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { search } from "../workers/vault/search.mjs";
import { compare } from "./setup.mjs";
import { register } from "./account.mjs";
import { repeatCipher } from "./fixtures.mjs";
import { fixture, output, service, text } from "./runtime.mjs";
import { callers, keysAddress, network, relay, signer, signingKeys, tester } from "./signer.mjs";
import { changeTools, checkAnnotations, readTools } from "./vaultwarden-changes.mjs";

const conf = {
  ACCESS_ISSUER: "https://owner-test.cloudflareaccess.com",
  ACCESS_AUDIENCE: "test-app",
  ENROLL_AUDIENCE: "enrollment",
  OWNER_SUBJECT: "test-user",
  MCP_HOST: "mcp.example.test",
};
const endpoint = new URL("https://" + conf.MCP_HOST + "/mcp");
const { privateKey, publicKey } = await generateKeyPair("RS256");
const now = Math.floor(Date.now() / 1000);
function token(extra = {}, key = privateKey) {
  return new SignJWT({
    type: "app",
    exp: now + 600,
    iat: now,
    iss: conf.ACCESS_ISSUER,
    aud: [conf.ACCESS_AUDIENCE],
    sub: conf.OWNER_SUBJECT,
    ...extra,
  })
    .setProtectedHeader({ alg: "RS256", kid: "test" })
    .sign(key);
}
function request(jwt, url = endpoint, options = {}) {
  return new Request(url, {
    method: "POST",
    ...options,
    headers: { ...(jwt ? { "cf-access-jwt-assertion": jwt } : {}), ...options.headers },
  });
}
const resolve = () => async () => publicKey;
test("The owner Access application is mandatory before the MCP transport", async () => {
  const jwt = await token();
  const failures = [
    [request(jwt, new URL("/other", endpoint)), 404],
    [request(jwt, new URL("/mcp?source=other", endpoint)), 404],
    [request(jwt, "https://different.example.test/mcp"), 404],
    [request(jwt, "http://mcp.example.test/mcp"), 404],
    [request(jwt, endpoint, { headers: { origin: "null" } }), 403],
    [request(jwt, endpoint, { headers: { origin: "https://other.example.test" } }), 403],
    [request(jwt, endpoint, { method: "GET" }), 405],
    [request(null), 401],
    [request("broken"), 401],
    [request(await token({ aud: ["enrollment"] })), 401],
    [request(await token({ aud: [conf.ACCESS_AUDIENCE, "enrollment"] })), 401],
    [request(await token({ iss: "https://other.cloudflareaccess.com" })), 401],
    [request(await token({ iat: undefined })), 401],
    [request(await token({ iat: now + 120 })), 401],
    [request(await token({ exp: now - 60 })), 401],
    [request(await token({ type: "org" })), 401],
    [request(await token({ sub: "other" })), 403],
    [request(await token({ common_name: "service" })), 403],
    [request(await token({}, (await generateKeyPair("RS256")).privateKey)), 401],
  ];
  for (const [req, status] of failures) {
    const response = await serve(req, conf, resolve);
    assert.equal(response.status, status);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(await response.text(), "");
  }
  for (const name of ["OWNER_SUBJECT", "ACCESS_ISSUER", "ACCESS_AUDIENCE", "ENROLL_AUDIENCE"]) {
    assert.equal((await serve(request(jwt), { ...conf, [name]: "" }, resolve)).status, 503);
  }
});

test("An older protocol version can neither start nor call a tool", async () => {
  const env = { ...conf, MANAGEMENT: { read: () => assert.fail("The vault was read") } };
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  const call = { name: "list_folders", arguments: {} };
  const initialize = {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "old", version: "1" },
  };
  for (const [version, method, params] of [
    [undefined, "initialize", initialize],
    ["2025-11-25", "tools/list", {}],
    ["2025-11-25", "tools/call", call],
    [undefined, "tools/call", call],
    // The new version also needs its method and name headers and its metadata.
    ["2026-07-28", "tools/call", call],
  ]) {
    const sent = request(await token(), endpoint, {
      headers: { ...headers, ...(version ? { "mcp-protocol-version": version } : {}) },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const response = await serve(sent, env, resolve);
    assert.equal(response.status, 400);
    assert.ok((await response.json()).error);
  }
});

const id = "90000000-0000-4000-8000-000000000001";
const snap = "a".repeat(64);
// Exercise URL serialization, including a delimiter in synthetic userinfo.
function withUserinfo(uri, name, value) {
  const url = new URL(uri);
  url.username = name;
  url.password = value;
  return url.href;
}

const entry = {
  id,
  name: "Example",
  type: 1,
  folderId: null,
  organizationId: null,
  collectionIds: [],
  favorite: false,
  revisionDate: "2026-12-17T00:00:00Z",
  archived: false,
  deleted: false,
  username: "Synthetic",
  uris: [
    {
      uri: withUserinfo("https://example.test/sensitive?q=sentinel#x", "user", "example"),
      match: 1,
    },
  ],
  hasTotp: false,
  cardNumber: null,
};
const detail = {
  ...entry,
  creationDate: entry.revisionDate,
  archivedDate: null,
  deletedDate: null,
  passwordRevisionDate: null,
  reprompt: false,
  autofillOnPageLoad: null,
  httpAuthenticationEnabled: null,
  attachments: [],
  passwordHistory: [],
  hidden: { password: null, totp: null },
  notes: "Visible note",
  fields: [],
  card: null,
  identity: null,
  sshKey: null,
  bankAccount: null,
  driversLicense: null,
  passport: null,
  unreadable: [],
  passkeys: [],
  totp: null,
};
const data = (value) => async () => value;
const history = { versions: [], more: false };
const reply = (item) => ({ snapshot: snap, unsupportedCount: 0, history, item });
// Answer a search as Vault does for these opened items.
function pageOf(rows, filter = {}) {
  const opened = rows.map((row) => ({ ...detail, ...row }));
  const { rows: items, scanned } = search(opened, filter);
  return {
    items,
    offset: 0,
    total: rows.length,
    next: scanned,
    snapshot: snap,
    unsupportedCount: 0,
  };
}
const vault =
  (rows) =>
  async ({ filter }) =>
    pageOf(rows, filter);
test("The MCP Worker has closed input and response schemas, including links", async () => {
  const unavailable = async (patch, input = { id }) =>
    assert.rejects(readTool("get_item", input, data(reply({ ...detail, ...patch }))));
  for (const patch of [
    { id: id.slice(0, -1) + "2" },
    { password: entry.name },
    { fields: [{ name: "a", type: "hidden", value: "never" }] },
    { fields: [{ name: "a", type: "hidden" }] },
    { fields: [{ name: "a", type: "text", value: "a", hidden: null }] },
    ...[
      "never",
      { value: "never" },
      { length: 1, characters: ["digits"], value: "never" },
      { length: 0, characters: ["digits"] },
      { length: 1, characters: ["never"] },
      { length: 1, characters: "never" },
    ].flatMap((facts) => [
      { fields: [{ name: "a", type: "hidden", hidden: facts }] },
      { hidden: { password: facts, totp: null } },
      { passwordHistory: [{ lastUsedDate: "a", field: null, hidden: facts }] },
    ]),
    { hidden: { password: null } },
    { hidden: { password: null, totp: null, code: null } },
    { uris: [{ uri: "https://example.test/", match: 6 }] },
    { attachments: [{ fileName: "a", size: 1, url: "never" }] },
    ...[101, 303, 305, 399, 999].map((linkedId) => ({
      fields: [{ name: "a", type: "linked", value: "never", linkedId }],
    })),
    { passkeys: [{ keyValue: "never" }] },
    { card: { code: "never", number: "never" } },
    { cardNumber: { first6: null, last4: "1111" } },
    { hasTotp: true, totp: { value: "123456", validUntilMs: Date.now() + 30000, period: 30 } },
    { notes: { unexpected: true } },
  ])
    await unavailable(patch);
  await unavailable(
    { hasTotp: true, totp: { value: "123456", validUntilMs: 0, period: 30 } },
    { id, totp: true },
  );
  await unavailable({}, { id, snapshot: "b".repeat(64) });
  for (const args of [
    { id, slot: "login.password" },
    { id, caller: "other" },
    { id, totp: 1 },
    { id, connectionId: "other" },
    { id, includeHidden: true },
  ])
    await unavailable({}, args);
  const page = pageOf([entry]);
  const first = await readTool("search_items", { query: "EXAMPLE.TEST" }, vault([entry]));
  assert.equal(first.items.length, 1);
  assert.deepEqual(first.items[0].hosts, ["example.test"]);
  assert.deepEqual(first.items[0].matches, []);
  assert.equal(first.items[0].fields, undefined);
  for (const needle of ["sentinel", "sensitive", "user:"])
    assert.ok(!JSON.stringify(first).includes(needle));
  const hit = { in: "notes", name: null, value: "x" };
  const [row] = page.items;
  await readTool("search_items", {}, data({ ...page, items: [{ ...row, matches: [hit] }] }));
  for (const patch of [
    { offset: 64 },
    { next: undefined },
    { next: 0 },
    { next: 2 },
    { total: 0 },
    { items: [row, row], total: 2, next: 2 },
    { items: [row, { ...row, id: id.slice(0, -1) + "2" }], total: 2, next: 1 },
    { items: [{ ...row, password: entry.name }] },
    { items: [{ ...row, matches: [{ ...hit, in: "password" }] }] },
    { items: [{ ...row, matches: [{ ...hit, value: "x".repeat(301) }] }] },
    { items: [{ ...row, fields: [{ type: "hidden", name: "a", value: "never" }] }] },
  ])
    await assert.rejects(readTool("search_items", {}, data({ ...page, ...patch })));
  await assert.rejects(readTool("search_items", { offset: 64 }, data(page)));
  await assert.rejects(readTool("read_field", {}, data(page)));
});

test("MCP accepts only the fixed parts of a card number and never searches them", async () => {
  const cardNumber = { first6: "411111", last4: "1111" };
  const card = { cardholderName: null, brand: null, expMonth: null, expYear: null };
  const row = { ...entry, type: 3, username: null, uris: [], cardNumber };
  const hidden = { number: null, code: null };
  const page = ({ cardNumber: parts, ...item }) => {
    const found = pageOf([item]);
    return data({ ...found, items: [{ ...found.items[0], cardNumber: parts }] });
  };
  const single = (item) => data(reply({ ...detail, ...item, hidden, card }));
  for (const parts of [cardNumber, { ...cardNumber, first6: null }, null]) {
    const item = { ...row, cardNumber: parts };
    const found = await readTool("search_items", { kind: "card" }, page(item));
    assert.deepEqual(found.items[0].cardNumber, parts);
    const read = await readTool("get_item", { id }, single(item));
    assert.deepEqual(read.item.cardNumber, parts);
  }
  for (const query of ["1111", "411111"]) {
    assert.deepEqual((await readTool("search_items", { query }, vault([row]))).items, []);
  }
  for (const parts of [
    undefined,
    "4111111111111111",
    { ...cardNumber, first6: "41111111" },
    { ...cardNumber, last4: "11111" },
    { ...cardNumber, last4: null },
    { ...cardNumber, length: 16 },
  ]) {
    const item = { ...row, cardNumber: parts };
    await assert.rejects(readTool("search_items", {}, page(item)));
    await assert.rejects(readTool("get_item", { id }, single(item)));
  }
  // Only a card may carry them.
  await assert.rejects(readTool("search_items", {}, page({ ...entry, cardNumber })));
});

async function searchIds(rows, args) {
  const result = await readTool("search_items", args, vault(rows));
  return result.items.map((row) => row.id);
}

test("Search defaults to a single literal substring and combines terms only within one item", async () => {
  const rows = [
    {
      ...entry,
      name: "Ｆｕｌｌ Cafe\u0301",
      username: "Ｔｒａｖｅｌ",
      uris: [
        ...entry.uris,
        ...["http://portal.test/login", "ftp://outside.test"].map((uri) => ({ uri, match: null })),
      ],
    },
    { ...entry, id: id.slice(0, -1) + "2", name: "Other", username: null, uris: [] },
  ];
  for (const mode of [{}, { queryMode: "literal" }]) {
    assert.deepEqual(await searchIds(rows, { ...mode, query: "full CAFÉ" }), [id]);
    assert.deepEqual(await searchIds(rows, { ...mode, query: "café travel" }), []);
  }
  const terms = (query) => searchIds(rows, { queryMode: "allTerms", query });
  assert.deepEqual(await terms("  example\tTRAVEL　café\nPORTAL.test  "), [id]);
  for (const query of ["travel other", "cafétravel", "travel .*", "travel user:"]) {
    assert.deepEqual(await terms(query), []);
  }
});

test("Favorite filtering composes with lifecycle state and unfiled selection", async () => {
  const rows = [];
  for (const state of ["active", "archived", "trash"]) {
    for (const favorite of [true, false]) {
      rows.push({
        ...entry,
        id: id.slice(0, -1) + String(rows.length + 1),
        favorite,
        archived: state === "archived",
        deleted: state === "trash",
      });
    }
    const [starred, other] = rows.slice(-2);
    assert.deepEqual(await searchIds(rows, { state }), [starred.id, other.id]);
    assert.deepEqual(await searchIds(rows, { state, favorite: true }), [starred.id]);
    assert.deepEqual(await searchIds(rows, { state, favorite: false }), [other.id]);
  }
  rows[1].folderId = id;
  assert.deepEqual(await searchIds(rows, {}), [rows[0].id, rows[1].id]);
  assert.deepEqual(
    await searchIds(rows, { state: "all" }),
    rows.map((row) => row.id),
  );
  assert.deepEqual(await searchIds(rows, { folderId: null, favorite: false, state: "all" }), [
    rows[3].id,
    rows[5].id,
  ]);
});

test("Invalid query modes and favorite filters are rejected before reading", async () => {
  let reads = 0;
  const source = async () => ++reads;
  for (const args of [
    { queryMode: "allTerms" },
    { queryMode: "allTerms", query: " 　\t" },
    { queryMode: "regex", query: "." },
    { favorite: null },
    { favorite: 0 },
    { favorite: "false" },
  ]) {
    await assert.rejects(readTool("search_items", args, source));
  }
  assert.equal(reads, 0);
});

test("Vault gets the filter as it is, and a stale response cannot satisfy a continuation", async () => {
  const args = {
    offset: 64,
    snapshot: snap,
    queryMode: "allTerms",
    query: "example",
    favorite: false,
  };
  const requests = [];
  const source = async (request) => {
    requests.push(request);
    return { ...pageOf([entry]), offset: 64, total: 65, next: 65, snapshot: "b".repeat(64) };
  };
  await assert.rejects(readTool("search_items", args, source));
  const { offset, snapshot, ...filter } = args;
  assert.deepEqual(requests, [{ op: "search", offset, snapshot, filter }]);
});

test("Management must declare bounded, snapshot-wide coverage on every response", async () => {
  const { unsupportedCount: _, ...page } = pageOf([entry]);
  const row = { snapshot: snap, history, item: detail };
  for (const patch of [
    {},
    { unsupportedCount: null },
    { unsupportedCount: 0.25 },
    { unsupportedCount: -1 },
    { unsupportedCount: 10_000 },
    { unsupportedCount: "1" },
    { unsupportedCount: 1, complete: true },
  ]) {
    await assert.rejects(readTool("search_items", {}, data({ ...page, ...patch })));
    await assert.rejects(readTool("get_item", { id }, data({ ...row, ...patch })));
  }
  const folders = { items: [], offset: 0, total: 0, snapshot: snap };
  await assert.rejects(readTool("list_folders", {}, data(folders)));
  const omitted = await readTool(
    "list_folders",
    {},
    data({ ...folders, unsupportedCount: 10_000 }),
  );
  assert.equal(omitted.complete, false);
  assert.equal(omitted.unsupportedCount, 10_000);
  for (const count of [0, 1, 9999]) {
    const source = async ({ filter }) => ({ ...pageOf([entry], filter), unsupportedCount: count });
    const found = await readTool("search_items", {}, source);
    const empty = await readTool("search_items", { query: "not present" }, source);
    const single = await readTool("get_item", { id }, data({ ...row, unsupportedCount: count }));
    assert.equal(found.items.length, 1);
    assert.deepEqual(empty.items, []);
    for (const result of [found, empty, single]) {
      assert.equal(result.coverage, "received-envelope");
      assert.equal(result.unsupportedCount, count);
      assert.equal(result.complete, count === 0);
    }
  }
});

test("MCP itself withholds credential-bearing userinfo and standalone OTP URIs", async () => {
  const keep = "https://example.test/path?q=abc%2Bdef&x=%40cell#part";
  const sensitive = [
    "\u001f  OtPaUtH://totp/test?secret=omit",
    "\u007f \u0001 otpauth-migration://offline?data=omit",
    "\t\nSTEAM:omit",
    "oT\tpAuTh:omit",
    "otpauth-migration://[bad host]/omit",
    withUserinfo("https://example.test/private?a=1#section", "omit", "p@ss"),
    withUserinfo("ftp://example.test/file", "", "omit"),
    "//omit:password@example.test",
    "\u007f https://omit@example.test",
    "https://omit:password@[invalid/",
  ];
  const fields = [...sensitive, keep, "Ordinary text"].map((value) => ({
    type: "text",
    name: null,
    value,
  }));
  const item = {
    ...detail,
    uris: [...sensitive, keep, "not a URL", "custom:omit@example.test", null].map((uri) => ({
      uri,
      match: 4,
    })),
    fields,
  };
  const result = await readTool("get_item", { id }, data(reply(item)));
  const { uris } = result.item;
  assert.equal(uris.length, item.uris.length);
  assert.ok(uris.every(({ match }) => match === "regularExpression"));
  assert.deepEqual(uris.map(({ uri }) => uri).filter(Boolean), [
    "https://example.test/private?a=1#section",
    "ftp://example.test/file",
    keep,
  ]);
  assert.deepEqual(result.item.fields.slice(-2), fields.slice(-2));
  const hidden = { length: null, characters: null };
  for (const field of result.item.fields.slice(0, -2))
    assert.deepEqual(field, { type: "text", name: null, hidden });
  assert.ok(!JSON.stringify(result).includes("omit"));
});

// Both Workers over the simulated provider, with the account that `register` connected.
async function instance({ key, upstream }) {
  const jwt = await token();
  const bindings = Object.fromEntries(Object.entries(conf).map(([key, val]) => [key, text(val)]));
  const jwk = { ...(await exportJWK(publicKey)), kid: "test", alg: "RS256", use: "sig" };
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    unsafeInspectDurableObjects: true,
    workers: [
      output("mcp", { ...bindings, ...callers.mcp }, "recludat-mcp", {
        outboundService: {
          type: "fetcher",
          handler(req) {
            assert.equal(req.url, conf.ACCESS_ISSUER + "/cdn-cgi/access/certs");
            assert.equal(req.headers.get("cf-access-jwt-assertion"), null);
            return Response.json({ keys: [jwk] });
          },
        },
      }),
      output(
        "vault",
        { PROTECTION_KEY: text(key), ...callers.vault },
        "recludat-vault",
        network(async (req) => {
          if (req.url === keysAddress) return signingKeys(req);
          const { url, method, signal, headers } = req;
          const Authorization = headers.get("authorization");
          const reply = await upstream.fetch(url, { method, signal, headers: { Authorization } });
          return new Response(reply.body, reply);
        }),
      ),
      signer(),
      fixture("tester", relay, { READ: service("recludat-vault", "Management") }),
    ],
  });
  const client = new Client(
    { name: "synthetic", version: "1.0.0" },
    { versionNegotiation: { mode: { pin: "2026-07-28" } } },
  );
  const transport = new StreamableHTTPClientTransport(endpoint, {
    fetch: async (input, options) => {
      const req = new Request(input, options);
      const headers = new Headers(req.headers);
      headers.set("cf-access-jwt-assertion", jwt);
      return mf.dispatchFetch(req.url, {
        method: req.method,
        headers,
        ...(req.body ? { body: await req.text() } : {}),
      });
    },
  });
  return { mf, client, transport };
}
const objectOf = (mf) =>
  mf.unsafeGetDurableObjectStorage("recludat-vault", "VaultState", { name: "apac-ne" });
// Puts the enrolled account in the place of the empty one.
async function connect(mf, { storage }) {
  const object = await objectOf(mf);
  const row = storage.sql.exec("SELECT * FROM account").one();
  const names = Object.keys(row);
  await object.exec(
    `UPDATE account SET ${names.map((name) => name + "=?").join(",")}`,
    ...Object.values(row),
  );
}
test("An MCP client can list and call the packaged tools through authenticated Workers", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { sync } = await register(t, "uri-totp", enrollment);
    const unsupportedId = "a0000000-0000-4000-8000-000000000005";
    sync.raw.sync = repeatCipher(sync.raw.sync, 65);
    const [{ name }] = sync.raw.sync.ciphers;
    sync.raw.sync.ciphers.push({
      object: "cipherDetails",
      id: unsupportedId,
      name,
      organizationId: null,
      folderId: null,
      type: 99,
    });
    const { mf, client, transport } = await instance(sync);
    const invoke = (name, args) => client.callTool({ name, arguments: args });
    const read = async (name, args) => {
      const result = await invoke(name, args);
      assert.ok(!result.isError, "Read should have succeeded");
      return JSON.parse(result.content[0].text);
    };
    try {
      assert.equal((await mf.dispatchFetch(endpoint.href, { method: "POST" })).status, 401);
      await client.connect(transport);
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map((t) => t.name).sort(), [...changeTools, ...readTools].sort());
      checkAnnotations(tools);
      // Claude Code cuts a longer one.
      for (const { name, description } of tools)
        assert.ok(description && description.length <= 4096, name);
      const properties = tools.find((tool) => tool.name === "search_items").inputSchema.properties;
      assert.equal(properties.favorite.type, "boolean");
      assert.deepEqual(properties.queryMode.enum, ["literal", "allTerms"]);
      assert.equal((await invoke("search_items", {})).isError, true);
      await connect(mf, sync);
      const direct = { target: "READ", method: "read", args: [{}] };
      assert.deepEqual(await (await tester(mf))(direct), { failed: true });
      const page = await read("search_items", { limit: 64 });
      assert.equal(page.items.length, 64);
      assert.equal(page.nextOffset, 64);
      const sample = page.items[0];
      const filtered = await read("search_items", {
        queryMode: "allTerms",
        query: sample.hosts[0] + " " + sample.name,
        favorite: sample.favorite,
        snapshot: page.snapshot,
        limit: 64,
      });
      const items = page.items.map((row) => ({ ...row, matches: [] }));
      assert.deepEqual(filtered, { ...page, items });
      const last = await read("search_items", { offset: page.nextOffset, snapshot: page.snapshot });
      assert.equal(last.nextOffset, null);
      assert.equal(last.items.length, 1);
      const args = { id: last.items[0].id, snapshot: last.snapshot };
      const item = await read("get_item", args);
      assert.equal(item.item.id, args.id);
      assert.equal(item.item.totp, null);
      assert.equal(item.item.password, undefined);
      assert.deepEqual(item.history, { versions: [], more: false, nextBefore: null });
      const code = await read("get_item", { ...args, totp: true });
      assert.ok(/^[0-9]{6}$/u.test(code.item.totp.value));
      const list = await read("list_folders", { snapshot: page.snapshot });
      assert.ok(Array.isArray(list.folders));
      for (const result of [page, last, item, code, list]) {
        assert.equal(result.coverage, "received-envelope");
        assert.equal(result.unsupportedCount, 1);
        assert.equal(result.complete, false);
        assert.ok(!JSON.stringify(result).includes(unsupportedId));
      }
      const omitted = await invoke("get_item", { id: unsupportedId, snapshot: page.snapshot });
      assert.equal(omitted.isError, true);
      assert.ok(!JSON.stringify(omitted).includes(unsupportedId));
      const bad = await invoke("get_item", { ...args, slot: "synthetic_private_argument" });
      assert.equal(bad.isError, true);
      assert.ok(!JSON.stringify(bad).includes("synthetic_private_argument"));
      await (await objectOf(mf)).exec("UPDATE account SET phase='empty', protected=''");
      assert.equal((await invoke("get_item", args)).isError, true);
      // Without an account nothing can be sent.
      const change = JSON.parse((await invoke("trash_item", args)).content[0].text);
      assert.deepEqual([change.status, change.reason], ["refused", "unavailable"]);
    } finally {
      await client.close();
      await mf.dispose();
    }
  }));

test("Each change tool sends one closed, typed request without a password", async () => {
  const id = "40000000-0000-4000-8000-000000000001";
  const folderId = "60000000-0000-4000-8000-000000000001";
  const snapshot = "a".repeat(64);
  const reply = { status: "done", reason: null, id, snapshot };
  const sent = [];
  const target = (request) => {
    sent.push(request);
    return reply;
  };
  const all = { uppercase: true, lowercase: true, digits: true, symbols: true };
  const login = { username: null, uris: [], notes: null, folderId: null };
  for (const [name, args, op, expected] of [
    [
      "create_login",
      { name: "A" },
      "create-login",
      { ...login, name: "A", password: { length: 20, ...all } },
    ],
    [
      "create_login",
      { name: "A", folderId, password: { length: 12, symbols: false } },
      "create-login",
      { ...login, name: "A", folderId, password: { length: 12, ...all, symbols: false } },
    ],
    [
      "add_field",
      { id, name: "A", value: "B" },
      "add-field",
      { id, name: "A", type: "text", value: "B", generate: null },
    ],
    [
      "add_field",
      { id, name: "A", value: false },
      "add-field",
      { id, name: "A", type: "boolean", value: "false", generate: null },
    ],
    ["create_folder", { name: "A" }, "create-folder", { name: "A" }],
    [
      "create_note",
      { name: "A", notes: "B" },
      "create-note",
      { name: "A", notes: "B", folderId: null },
    ],
    [
      "add_field",
      { id, name: "A", value: "B", hidden: true },
      "add-field",
      { id, name: "A", type: "hidden", value: "B", generate: null },
    ],
    [
      "add_field",
      { id, name: "A", generate: { length: 4, symbols: false }, hidden: true },
      "add-field",
      {
        id,
        name: "A",
        type: "hidden",
        value: null,
        generate: { length: 4, ...all, symbols: false },
      },
    ],
    [
      "create_item",
      { name: "A", card: { number: "1" } },
      "create-item",
      { name: "A", notes: null, folderId: null, content: { card: { number: "1" } } },
    ],
    [
      "create_item",
      { name: "A", identity: { city: "C" }, notes: "B", folderId },
      "create-item",
      { name: "A", notes: "B", folderId, content: { identity: { city: "C" } } },
    ],
    ...[
      { sshKey: {} },
      { sshKey: { privateKey: "A" } },
      { bankAccount: { iban: "A" } },
      { driversLicense: { licenseNumber: "A" } },
      { passport: { issueDate: "2026-01-02" } },
    ].map((content) => [
      "create_item",
      { name: "A", ...content },
      "create-item",
      { name: "A", notes: null, folderId: null, content },
    ]),
    ["rename_folder", { id, name: "A" }, "rename-folder", { id, name: "A" }],
    ["delete_folder", { id }, "delete-folder", { id }],
    ["set_favorite", { id, favorite: false }, "favorite", { id, favorite: false }],
    ["move_item", { id, folderId: null }, "move", { id, folderId: null }],
    ["archive_item", { id }, "archive", { id }],
    ["unarchive_item", { id }, "unarchive", { id }],
    ["trash_item", { id }, "trash", { id }],
    ["restore_item", { id }, "restore", { id }],
  ]) {
    assert.deepEqual(await changeTool(name, { ...args, snapshot }, target), reply);
    assert.deepEqual(sent.pop(), { op, snapshot, args: expected });
    // Each call needs the state that the client has read.
    await assert.rejects(changeTool(name, args, target));
    await assert.rejects(changeTool(name, { ...args, snapshot, extra: true }, target));
  }
  for (const password of ["chosen", { value: "chosen" }, { length: 7 }, { length: 129 }])
    await assert.rejects(changeTool("create_login", { name: "A", password, snapshot }, target));
  for (const uri of ["shop.example.test", "androidapp://example", "https://user@example.test/"])
    await assert.rejects(changeTool("create_login", { name: "A", uris: [uri], snapshot }, target));
  const card = { number: "1" };
  for (const content of [
    {},
    { card: {} },
    { card, identity: { city: "C" } },
    { card: { city: "C" } },
    { card: { number: null } },
    { bankAccount: {} },
    { sshKey: {}, card },
    { sshKey: { publicKey: "A" } },
  ])
    await assert.rejects(changeTool("create_item", { name: "A", ...content, snapshot }, target));
  for (const field of [
    { value: true, hidden: true },
    { hidden: true },
    { generate: {} },
    { generate: {}, hidden: false },
    { generate: {}, hidden: true, value: "B" },
    { generate: { length: 3 }, hidden: true },
    {
      generate: { uppercase: false, lowercase: false, digits: false, symbols: false },
      hidden: true,
    },
  ])
    await assert.rejects(changeTool("add_field", { id, name: "A", ...field, snapshot }, target));
  const unseen = { id, name: "A", value: "https://user:@example.test/", snapshot };
  assert.equal((await changeTool("add_field", unseen, target)).reason, "unsupported-value");
  await assert.rejects(changeTool("delete_item", { id, snapshot }, target));
  assert.deepEqual(sent, []);
  const unknown = { status: "unknown", reason: null, id: null, snapshot: null };
  for (const answer of [null, { ...reply, password: reply.id }, { ...reply, status: "deleted" }])
    assert.deepEqual(await changeTool("trash_item", { id, snapshot }, () => answer), unknown);
  const lost = () => {
    throw new Error("private diagnostic");
  };
  assert.deepEqual(await changeTool("trash_item", { id, snapshot }, lost), unknown);
});
