import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { retention } from "../workers/retention.mjs";
import { VersionStore } from "../workers/sync/versions.mjs";
import { memory } from "./registered.mjs";

const denied = { name: "Error", message: "unavailable" };
const userId = crypto.randomUUID();
const itemId = crypto.randomUUID();
const newKey = () => randomBytes(32).toString("base64url");
const version = (record, more = {}) => ({
  id: crypto.randomUUID(),
  userId,
  itemId,
  record,
  note: "sealed",
  ...more,
});

test("Old items are protected at rest and bound to their user, item and operation", async (t) => {
  const sql = memory(t);
  const key = newKey();
  const store = new VersionStore({ sql }, key);
  const first = version('{"name":"2.synthetic-ciphertext"}');
  await store.save(first);
  const [row] = sql.exec("SELECT * FROM version").toArray();
  assert.ok(!JSON.stringify(row).includes("synthetic-ciphertext"));
  assert.ok(!JSON.stringify(row).includes("sealed"));
  const opened = await store.read(userId, itemId, first.id);
  assert.equal(opened.record, first.record);
  assert.equal(opened.note, "sealed");
  await assert.rejects(store.read(crypto.randomUUID(), itemId, first.id), denied);
  await assert.rejects(store.read(userId, crypto.randomUUID(), first.id), denied);
  await assert.rejects(new VersionStore({ sql }, newKey()).read(userId, itemId, first.id), denied);
  // A row moved to another item no longer opens.
  const other = crypto.randomUUID();
  sql.exec("UPDATE version SET item=?", other);
  await assert.rejects(store.read(userId, other, first.id), denied);
});

test("A version which cannot be stored whole is refused before the provider write", async (t) => {
  const store = new VersionStore({ sql: memory(t) }, newKey());
  const saved = version("x".repeat(512 * 1024));
  await store.save(saved);
  assert.equal((await store.read(userId, itemId, saved.id)).record.length, 512 * 1024);
  await assert.rejects(store.save(version("x".repeat(1024 * 1024))), denied);
  await assert.rejects(store.save(version("")), denied);
  await assert.rejects(store.save({ ...version("again"), id: saved.id }));
  assert.equal(store.count(), 1);
  await assert.rejects(new VersionStore({ sql: memory(t) }, undefined).save(saved), denied);
});

test("Versions list newest first across pages and expire after one year", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const store = new VersionStore({ sql: memory(t) }, newKey());
  assert.equal(store.expire(), null);
  const start = now;
  for (let index = 0; index < 23; index += 1) {
    // Pairs share a time. Paging must not skip or repeat either of them.
    if (index % 2 === 0) now += 1000;
    await store.save(version("record-" + index));
  }
  await store.save(version("elsewhere", { itemId: crypto.randomUUID() }));
  const seen = [];
  let before = null;
  let more;
  do {
    const page = await store.list(userId, itemId, before);
    seen.push(...page.versions);
    before = page.versions.at(-1).id;
    ({ more } = page);
  } while (more);
  assert.equal(new Set(seen.map(({ record }) => record)).size, 23);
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
  const store = new VersionStore({ sql: memory(t) }, newKey());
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
