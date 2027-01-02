// The production store, account and WASM module over a simulated provider.
import assert from "node:assert/strict";
import { nodeSdk } from "pateat/packages/bitwarden/src/__fixtures__/node-sdk";
import { prepareChange } from "../.build/bw_client.js";
import { changeAccount } from "../workers/vault/changes.mjs";
import { readHistory, readItem } from "../workers/vault/history.mjs";
import { Journal } from "../workers/vault/journal.mjs";
import { manage } from "../workers/vault/management.mjs";
import { readReceipts, Receipts } from "../workers/vault/receipts.mjs";
import { VersionStore } from "../workers/vault/versions.mjs";
import { register } from "./account.mjs";
import { rawFixture } from "./fixtures.mjs";

export const api = "https://api.bitwarden.com";
export const folder = "60000000-0000-4000-8000-000000000001";
const allClasses = { uppercase: true, lowercase: true, digits: true, symbols: true };
export const login = {
  name: "Synthetic shop",
  username: "synthetic@example.test",
  uris: ["https://shop.example.test/login"],
  notes: null,
  folderId: null,
  password: { length: 24, ...allClasses },
};

const actions = {
  archive: (item, date) => ({ ...item, archivedDate: date }),
  unarchive: (item) => ({ ...item, archivedDate: null }),
  delete: (item, date) => ({ ...item, deletedDate: date }),
  restore: (item) => ({ ...item, deletedDate: null }),
};

// The provider's documented behavior for the fixed routes, over the same
// encrypted account that every read gets. Every other request fails the test.
function provider(sync) {
  const config = () => Response.json({ featureStates: { "pm-32009-new-item-types": true } });
  const state = { requests: [], before: null, answer: null, violations: [], config };
  const { raw } = sync;
  const read = sync.upstream.fetch;
  let tick = 0;
  const date = () => new Date(Date.UTC(2026, 0, 1) + ++tick * 1000).toISOString();

  function apply(method, path, body) {
    const { ciphers, folders } = raw.sync;
    if (method === "POST" && path === "/ciphers") {
      const { encryptedFor, encryptedByKeyId: _key, ...stored } = body;
      assert.equal(encryptedFor, sync.session.userId);
      ciphers.push({
        ...rawFixture("v1").sync.ciphers[0],
        name: null,
        notes: null,
        login: null,
        fields: null,
        secureNote: null,
        ...stored,
        id: crypto.randomUUID(),
        data: stored.data ?? null,
        creationDate: date(),
        revisionDate: date(),
      });
      return true;
    }
    if (method === "POST" && path === "/folders") {
      assert.deepEqual(Object.keys(body), ["name"]);
      folders.push({ id: crypto.randomUUID(), name: body.name, revisionDate: date() });
      return true;
    }
    const deleted = method === "DELETE" && /^\/folders\/([0-9a-f-]{36})$/u.exec(path)?.[1];
    if (deleted) {
      assert.equal(body, undefined);
      const index = folders.findIndex((entry) => entry.id === deleted);
      if (index < 0) return false;
      folders.splice(index, 1);
      // Like the provider, keep the items and take them out of the folder.
      for (const item of ciphers) if (item.folderId === deleted) item.folderId = null;
      return true;
    }
    if (method !== "PUT") return false;
    const renamed = /^\/folders\/([0-9a-f-]{36})$/u.exec(path)?.[1];
    if (renamed) {
      assert.deepEqual(Object.keys(body), ["name"]);
      const found = folders.find((entry) => entry.id === renamed);
      if (found) Object.assign(found, { name: body.name, revisionDate: date() });
      return Boolean(found);
    }
    if (path === "/ciphers/move") {
      const found = ciphers.find(({ id }) => id === body.ids[0]);
      assert.equal(body.ids.length, 1);
      found.folderId = body.folderId;
      return true;
    }
    const [, id, action] = /^\/ciphers\/([0-9a-f-]{36})(?:\/([a-z]+))?$/u.exec(path) ?? [];
    const index = ciphers.findIndex((item) => item.id === id);
    if (index < 0) return false;
    const item = ciphers[index];
    if (action === "partial") {
      // Both values are set, and the item keeps its revision.
      assert.deepEqual(Object.keys(body).toSorted(), ["favorite", "folderId"]);
      Object.assign(item, body);
      return true;
    }
    if (action) {
      if (!Object.hasOwn(actions, action) || body !== undefined) return false;
      ciphers[index] = { ...actions[action](item, date()), revisionDate: date() };
      return true;
    }
    const { encryptedFor, encryptedByKeyId: _key, lastKnownRevisionDate, ...stored } = body;
    assert.equal(encryptedFor, sync.session.userId);
    assert.equal(lastKnownRevisionDate, item.revisionDate);
    ciphers[index] = { ...item, ...stored, data: stored.data ?? null, revisionDate: date() };
    return true;
  }

  sync.upstream.fetch = async (url, init) => {
    if (url === api + "/sync" || !url.startsWith(api + "/")) return read(url, init);
    const { value } = await sync.store.load();
    // No earlier state can be given out again.
    assert.equal(value.retired, true);
    assert.equal(init.headers.Authorization, "Bearer " + value.session.accessToken);
    assert.equal(init.redirect, "manual");
    const path = url.slice(api.length);
    if (init.method === "GET") {
      if (path === "/config") return state.config();
      const [, kind, id] = /^\/(ciphers|folders)\/([0-9a-f-]{36})$/u.exec(path) ?? [];
      const found = raw.sync[kind]?.find((entry) => entry.id === id);
      return found ? Response.json(found) : new Response(null, { status: 404 });
    }
    const body = init.body === undefined ? undefined : JSON.parse(init.body);
    state.requests.push({ method: init.method, path, body });
    const response = await state.before?.(path, body);
    if (response) return response;
    if (!apply(init.method, path, body)) {
      state.violations.push(init.method + " " + path);
      return new Response(null, { status: 500 });
    }
    return state.answer ? state.answer() : new Response(null, { status: 200 });
  };
  return state;
}

export async function open(t, name, enrollment, edit) {
  const account = await register(t, name, enrollment);
  const { sync, deps } = account;
  const { storage, key } = sync;
  const journal = new Journal(storage, key);
  const receipts = new Receipts(storage, key);
  const versions = new VersionStore(storage, key);
  const upstream = provider(sync);
  // A sealed item has no separate encrypted name to borrow.
  const [{ name: label }] = sync.raw.sync.ciphers;
  if (label)
    sync.raw.sync.folders.push({
      id: folder,
      name: label,
      revisionDate: "2024-01-30T17:55:36.150Z",
    });
  edit?.(sync.raw.sync);
  const all = {
    ...deps,
    prepareChange,
    journal,
    versions,
    receipts,
    schedule: async () => {},
    follow: async () => {},
  };
  const confirm = (state) => deps.account.confirm(state);
  const read = (request) => {
    if (request.op === "changes") return readReceipts(all, request);
    const answer = { history: readHistory, item: readItem }[request.op] ?? manage;
    return deps.account.use((state) => answer({ ...deps, state, confirm, versions }, request));
  };
  const first = { op: "search", offset: 0, snapshot: null, filter: { limit: 1 } };
  const snapshot = async () => (await read(first)).snapshot;
  const change = async (op, args, expected) =>
    changeAccount(all, { op, args, snapshot: expected ?? (await snapshot()) });
  /** Sends a prepared change directly, past everything that checks it first. */
  const send = (request, keep) =>
    deps.account.change(async (access) => access.submit(await access.read(), request, keep));
  const detail = async (id) => (await read({ op: "item", id, snapshot: null, totp: false })).item;
  const { id } = sync.raw.sync.ciphers[0];
  return {
    ...account,
    all,
    upstream,
    versions,
    receipts,
    read,
    snapshot,
    change,
    send,
    detail,
    id,
    raw: sync.raw.sync,
  };
}

export function decrypt(enrollment, wrapped, text) {
  const user = Uint8Array.fromBase64(enrollment.userKey);
  const key = wrapped ? nodeSdk.PureCrypto.unwrap_symmetric_key(wrapped, user) : user;
  return nodeSdk.PureCrypto.symmetric_decrypt_string(text, key);
}
