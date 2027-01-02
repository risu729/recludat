import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { contentOf, digestOf } from "../workers/cipher.mjs";
import { VersionStore } from "../workers/sync/versions.mjs";
import { exportChanges, exportVersions } from "../workers/vault/export.mjs";
import { Notes } from "../workers/vault/notes.mjs";
import { Receipts } from "../workers/vault/receipts.mjs";
import { memory } from "./registered.mjs";

const newKey = () => randomBytes(32).toString("base64url");
const users = [crypto.randomUUID(), crypto.randomUUID()];
async function pages(read) {
  const found = [];
  for (let after = null; ; after = found.at(-1).id) {
    const page = await read(after);
    if (page.length === 0) return found;
    found.push(...page);
  }
}
const byId = (rows) => rows.toSorted((left, right) => (left.id < right.id ? -1 : 1));

test("Every kept version leaves once with its item, note and time", async (t) => {
  const sql = memory(t);
  const key = newKey();
  const store = new VersionStore({ sql }, key);
  const notes = new Notes(newKey());
  const expected = [];
  for (let index = 0; index < 23; index += 1) {
    const userId = users[index % 2];
    const itemId = crypto.randomUUID();
    const id = crypto.randomUUID();
    const item = { id: itemId, organizationId: null, type: 1, name: "2.synthetic" + index };
    const written = [{ field: "username", name: null }];
    const note = { op: "set-values", base: await digestOf(contentOf(item)), written, source: null };
    const record = JSON.stringify(item);
    const sealed = await notes.seal({ versionId: id, userId, itemId, ...note });
    const savedAt = await store.save({ id, userId, itemId, record, note: sealed });
    expected.push({ id, userId, itemId, savedAt, record, note });
  }
  const source = { exportVersions: (after) => store.export(after) };
  const read = (after) => exportVersions({ source, notes }, after);
  assert.deepEqual(await pages(read), byId(expected));
  // What no longer opens is missing in its row and does not hold back the others.
  const [first, second, third, ...rest] = byId(expected);
  const savedAt = first.savedAt + 1;
  sql.exec("UPDATE version SET saved=? WHERE id=?", savedAt, first.id);
  await store.discard(second.userId, second.itemId, second.id);
  second.savedAt = await store.save({ ...second, note: "another note" });
  await store.discard(third.userId, third.itemId, third.id);
  assert.deepEqual(await pages(read), [
    { ...first, savedAt, record: null, note: null },
    { ...second, note: null },
    ...rest,
  ]);
  await assert.rejects(read("other"), { message: "unavailable" });
});

test("Every change record leaves once with its result and time", async (t) => {
  const sql = memory(t);
  const receipts = new Receipts({ sql }, newKey());
  const expected = [];
  for (let index = 0; index < 101; index += 1) {
    const id = crypto.randomUUID();
    const user = users[index % 2];
    const sent = Date.now() - index;
    const target = index % 3 ? crypto.randomUUID() : null;
    const result = { status: "done", own: true, before: null, after: "2026-12-24T00:00:00Z" };
    const value = { operation: "archive", target, ...result };
    receipts.insert(await receipts.seal({ id, user, sent, value }));
    expected.push({ id, userId: user, sentAt: sent, value });
  }
  const read = (after) => exportChanges(receipts, after);
  assert.deepEqual(await pages(read), byId(expected));
  const [first] = byId(expected);
  sql.exec("UPDATE receipt SET sent=sent+1 WHERE id=?", first.id);
  const [broken, ...others] = await pages(read);
  assert.deepEqual([broken.id, broken.value], [first.id, null]);
  assert.ok(others.every(({ value }) => value));
});
