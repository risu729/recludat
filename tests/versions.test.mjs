import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { retention } from "../workers/retention.mjs";
import { VersionStore } from "../workers/vault/versions.mjs";
import { database } from "./registered.mjs";

const denied = { name: "Error", message: "unavailable" };
const userId = crypto.randomUUID();
const itemId = crypto.randomUUID();
const newKey = () => randomBytes(32).toString("base64url");
const version = (name, more = {}) => ({
  id: crypto.randomUUID(),
  userId,
  itemId,
  item: { id: itemId, name },
  op: "set-values",
  written: [{ field: "notes", name: null }],
  ...more,
});

test("Old items are protected at rest and bound to their user, item and operation", async (t) => {
  const storage = database(t);
  const { sql } = storage;
  const key = newKey();
  const store = new VersionStore(storage, key);
  const first = version("2.synthetic-ciphertext");
  await store.save(first);
  const [row] = sql.exec("SELECT * FROM version").toArray();
  assert.ok(!JSON.stringify(row).includes("synthetic-ciphertext"));
  assert.ok(!JSON.stringify(row).includes("notes"));
  const opened = await store.read(userId, itemId, first.id);
  const { item, op, written, source } = opened;
  assert.deepEqual(
    { item, op, written },
    { item: first.item, op: first.op, written: first.written },
  );
  assert.equal(source, null);
  await assert.rejects(store.read(crypto.randomUUID(), itemId, first.id), denied);
  await assert.rejects(store.read(userId, crypto.randomUUID(), first.id), denied);
  await assert.rejects(new VersionStore(storage, newKey()).read(userId, itemId, first.id), denied);
  // A row moved to another item no longer opens.
  const other = crypto.randomUUID();
  sql.exec("UPDATE version SET item=?", other);
  await assert.rejects(store.read(userId, other, first.id), denied);
});

test("A version which cannot be stored whole is refused before the provider write", async (t) => {
  const store = new VersionStore(database(t), newKey());
  const saved = version("x".repeat(512 * 1024));
  await store.save(saved);
  assert.equal((await store.read(userId, itemId, saved.id)).item.name.length, 512 * 1024);
  await assert.rejects(store.save(version("x".repeat(1024 * 1024))), denied);
  // Only the user's own item, under its own ID.
  const foreign = { item: { id: crypto.randomUUID() } };
  await assert.rejects(store.save(version("", foreign)), denied);
  const shared = { item: { id: itemId, organizationId: crypto.randomUUID() } };
  await assert.rejects(store.save(version("", shared)), denied);
  await assert.rejects(store.save({ ...version("again"), id: saved.id }));
  assert.equal(store.count(), 1);
  await assert.rejects(new VersionStore(database(t), undefined).save(saved), denied);
});

test("Versions list newest first across pages and expire after one year", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const store = new VersionStore(database(t), newKey());
  assert.equal(store.expire(), null);
  const start = now;
  const other = crypto.randomUUID();
  for (let index = 0; index < 23; index += 1) {
    // Pairs share a time. Paging must not skip or repeat either of them.
    if (index % 2 === 0) now += 1000;
    await store.save(version("record-" + index));
  }
  await store.save(version("elsewhere", { itemId: other, item: { id: other } }));
  const seen = [];
  let before = null;
  let more;
  do {
    const page = await store.list(userId, itemId, before);
    seen.push(...page.versions);
    before = page.versions.at(-1).id;
    ({ more } = page);
  } while (more);
  assert.equal(new Set(seen.map(({ item }) => item.name)).size, 23);
  assert.deepEqual(
    seen.map(({ savedAt }) => savedAt),
    seen.map(({ savedAt }) => savedAt).toSorted((a, b) => b - a),
  );
  assert.equal(store.expire(), start + 1000 + retention);
  // An expired row is unreadable even before the alarm removes it.
  const [oldest] = seen.slice(-1);
  now = oldest.savedAt + retention;
  await assert.rejects(store.read(userId, itemId, oldest.id), denied);
  assert.equal(store.count(), 24);
  store.expire();
  assert.equal(store.count(), 22);
});

test("Only the named version is discarded, and the owner can delete them all", async (t) => {
  const store = new VersionStore(database(t), newKey());
  const kept = version("kept");
  const dropped = version("dropped");
  await store.save(kept);
  await store.save(dropped);
  store.discard(userId, crypto.randomUUID(), dropped.id);
  assert.equal(store.count(), 2);
  store.discard(userId, itemId, dropped.id);
  const { versions } = await store.list(userId, itemId);
  assert.deepEqual(
    versions.map(({ id }) => id),
    [kept.id],
  );
  store.clear();
  assert.equal(store.count(), 0);
});
