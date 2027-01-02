import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { changes as changeTools } from "../workers/mcp/change.mjs";
import { readTool } from "../workers/mcp/read.mjs";
import { Alarm } from "../workers/alarm.mjs";
import { retention } from "../workers/retention.mjs";
import { operations } from "../workers/requests.mjs";
import { readReceipts, Receipts } from "../workers/vault/receipts.mjs";
import { Settling } from "../workers/vault/settling.mjs";
import { folder, login, open } from "./changes.mjs";
import { database } from "./registered.mjs";
import { compare } from "./setup.mjs";

const denied = { name: "Error", message: "unavailable" };
const lose = () => {
  throw new Error("Connection lost");
};
function later(t, ms) {
  const now = Date.now();
  t.mock.method(Date, "now", () => now + ms);
}
async function start(t, name, enrollment) {
  const account = await open(t, name, enrollment);
  const list = async (args = {}) => (await readTool("list_changes", args, account.read)).changes;
  return { ...account, list };
}
const brief = ({ operation, id, status, changedBy }) => [operation, id, status, changedBy];

test("Every kind of change leaves one record without names or values", (t) =>
  compare("uri-totp", async ({ enrollment }) => {
    const { change, list, id, raw, versions, receipts, upstream } = await start(
      t,
      "uri-totp",
      enrollment,
    );
    const values = [
      { field: "username", name: null, value: "private-username", generate: null },
      { field: "password", name: null, value: "private-password", generate: null },
    ];
    const kept = async () => {
      const [first] = (await versions.list(enrollment.metadata.userId, id)).versions;
      return first.id;
    };
    const expected = [];
    const steps = [
      ["create-login", () => ({ ...login, name: "private-login" })],
      ["create-folder", () => ({ name: "private-folder" })],
      ["delete-folder", () => ({ id: expected[0][1] })],
      ["create-note", () => ({ name: "private-note", notes: "private-text", folderId: null })],
      [
        "create-item",
        () => ({
          name: "private-card",
          notes: null,
          folderId: null,
          content: { card: { code: "private-code" } },
        }),
      ],
      ["rename-folder", () => ({ id: folder, name: "private-name" })],
      ["favorite", () => ({ id, favorite: true })],
      [
        "add-field",
        () => ({ id, name: "private-field", type: "text", value: "private-value", generate: null }),
      ],
      ["move", () => ({ id, folderId: folder })],
      ["archive", () => ({ id })],
      ["unarchive", () => ({ id })],
      ["trash", () => ({ id })],
      ["restore", () => ({ id })],
      ["set-values", () => ({ id, values, overwrite: true })],
      ["edit-uris", () => ({ id, add: ["https://private.example.test/"], remove: [] })],
      ["restore-uris", async () => ({ id, version: await kept() })],
      [
        "restore-values",
        async () => ({
          id,
          version: (await versions.list(enrollment.metadata.userId, id)).versions.at(-1).id,
          targets: [{ field: "username", name: null }],
        }),
      ],
    ];
    for (const [op, args] of steps) {
      const result = await change(op, await args());
      assert.equal(result.status, "done", op + " " + result.reason);
      expected.unshift([op, result.id, "done", "recludat"]);
    }
    const all = await list();
    assert.deepEqual(all.map(brief), expected);
    // Every operation has a test, a tool and a name in the records.
    const names = operations.toSorted();
    assert.deepEqual(steps.map(([op]) => op).toSorted(), names);
    assert.deepEqual(
      Object.values(changeTools)
        .map(({ op }) => op)
        .toSorted(),
      names,
    );
    assert.ok(!JSON.stringify(all).includes("private"));
    assert.ok(all.every(({ client }) => client === "unknown"));
    const [found] = raw.ciphers.filter((item) => item.id === id);
    assert.equal(all[0].revisionAfter, found.revisionDate);
    assert.equal(all[0].revisionBefore, all[1].revisionAfter);
    const renamed = all.find(({ operation }) => operation === "rename-folder");
    assert.equal(renamed.revisionBefore, "2024-01-30T17:55:36.150Z");
    assert.equal(renamed.revisionAfter, raw.folders[0].revisionDate);
    // Moving an item leaves the provider's revision as it was.
    const move = all.find(({ operation }) => operation === "move");
    assert.equal(move.revisionBefore, move.revisionAfter);
    assert.equal(all.at(-1).revisionBefore, null);
    assert.equal(new Set(all.map(({ operationId }) => operationId)).size, all.length);
    assert.equal(
      all[1].operationId,
      (await versions.list(enrollment.metadata.userId, id)).versions[1].id,
    );
    assert.deepEqual(
      (await list({ id })).map(brief),
      expected.filter(([, target]) => target === id),
    );
    // Refused and unchanged calls sent nothing and leave no record.
    assert.equal((await change("restore", { id })).status, "unchanged");
    assert.equal((await change("create-folder", { name: "private-name" })).status, "refused");
    assert.equal(receipts.count(), upstream.requests.length);
  }));

test("Two callers and an external edit cannot be told apart by a record", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, raw, upstream, snapshot } = await start(t, "v1", enrollment);
    // Both callers read the same state and send the same request.
    const expected = await snapshot();
    const [first, second] = [
      await change("archive", { id }, expected),
      await change("archive", { id }, expected),
    ];
    assert.deepEqual([first.status, second.status], ["done", "done"]);
    assert.equal(upstream.requests.length, 1);
    assert.deepEqual((await list()).map(brief), [["archive", id, "done", "recludat"]]);
    // Another app edits the item. Only its revision shows, as the state that
    // the next change found.
    const before = await list();
    raw.ciphers[0].favorite = true;
    raw.ciphers[0].revisionDate = "2026-01-02T03:04:05Z";
    assert.equal((await change("unarchive", { id })).status, "done");
    const [latest, ...rest] = await list();
    assert.deepEqual(rest, before);
    assert.equal(latest.revisionBefore, "2026-01-02T03:04:05Z");
    assert.equal(latest.client, "unknown");
    assert.deepEqual(await list({ id: folder }), []);
  }));

test("A lost answer never claims a state that another client could have set", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, raw, upstream } = await start(t, "v1", enrollment);
    // The request is lost and another app archives the same item.
    upstream.before = () => {
      raw.ciphers[0].archivedDate = "2026-01-02T00:00:00Z";
      lose();
    };
    assert.equal((await change("archive", { id })).status, "done");
    assert.deepEqual((await list()).map(brief), [["archive", id, "done", "unknown"]]);
    // New ciphertext is unique, so a found creation is Recludat's own.
    upstream.before = null;
    upstream.answer = lose;
    const made = await change("create-login", login);
    assert.deepEqual(brief((await list())[0]), ["create-login", made.id, "done", "recludat"]);
    // The same is true of a new value. A cleared value leaves nothing to find.
    const set = async (value) => {
      const values = [{ field: "username", name: null, value, generate: null }];
      const { status } = await change("set-values", { id: made.id, values, overwrite: true });
      assert.equal(status, "done");
      return brief((await list())[0]);
    };
    assert.deepEqual(await set("other"), ["set-values", made.id, "done", "recludat"]);
    assert.deepEqual(await set(null), ["set-values", made.id, "done", "unknown"]);
  }));

test("A sealed item found after a lost answer is always Recludat's own", (t) =>
  compare("v2", async ({ enrollment }) => {
    const { change, list, raw, upstream } = await start(t, "v2", enrollment);
    const { id } = await change("create-login", login);
    assert.ok(raw.ciphers.at(-1).data);
    upstream.answer = lose;
    for (const value of ["other", null]) {
      const values = [{ field: "username", name: null, value, generate: null }];
      assert.equal((await change("set-values", { id, values, overwrite: true })).status, "done");
      assert.deepEqual(brief((await list())[0]), ["set-values", id, "done", "recludat"]);
    }
  }));

test("A result found by a later call does not name a later revision", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, upstream, raw, sync } = await start(t, "v1", enrollment);
    const { fetch } = sync.upstream;
    upstream.answer = () => {
      sync.upstream.fetch = lose;
      return new Response(null, { status: 200 });
    };
    assert.equal((await change("create-login", login)).status, "unknown");
    sync.upstream.fetch = fetch;
    upstream.answer = null;
    // Another app archives the new item before anything settles the record.
    const made = raw.ciphers.at(-1);
    made.archivedDate = "2026-01-02T00:00:00Z";
    made.revisionDate = "2026-01-02T00:00:00Z";
    assert.equal((await change("create-folder", { name: "Travel" })).status, "done");
    const [, record] = await list();
    assert.deepEqual(brief(record), ["create-login", made.id, "done", "recludat"]);
    assert.equal(record.revisionAfter, null);
  }));

test("Nothing is sent without its record and the time to delete it", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, id, all, upstream, receipts } = await start(t, "v1", enrollment);
    const { schedule } = all;
    receipts.insert = lose;
    assert.equal((await change("archive", { id })).reason, "unavailable");
    delete receipts.insert;
    all.schedule = lose;
    assert.equal((await change("trash", { id })).status, "unknown");
    assert.deepEqual([upstream.requests.length, receipts.count()], [0, 1]);
    all.schedule = schedule;
  }));

test("A record follows its change from unknown to the settled result", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, snapshot, upstream, raw } = await start(t, "v1", enrollment);
    upstream.before = lose;
    const expected = await snapshot();
    assert.equal((await change("archive", { id }, expected)).status, "unknown");
    const lost = await change("create-folder", { name: "Travel" });
    assert.equal(lost.status, "unknown");
    assert.deepEqual((await list()).map(brief), [
      ["create-folder", null, "unknown", "unknown"],
      ["archive", id, "unknown", "unknown"],
    ]);
    upstream.before = null;
    later(t, 61_000);
    assert.equal((await change("archive", { id }, expected)).status, "not-applied");
    assert.deepEqual((await list()).map(brief), [
      ["create-folder", null, "not-applied", "unknown"],
      ["archive", id, "not-applied", "unknown"],
    ]);
    upstream.before = () => {
      raw.ciphers[0].favorite = true;
    };
    assert.equal((await change("archive", { id })).status, "conflict");
    const [conflict] = await list();
    assert.deepEqual(brief(conflict), ["archive", id, "conflict", "unknown"]);
    assert.equal(conflict.revisionAfter, null);
  }));

test("A change that was not sent leaves no record", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, id, raw, receipts, upstream } = await start(t, "v1", enrollment);
    const { insert } = receipts;
    receipts.insert = async (...args) => {
      const row = await insert.apply(receipts, args);
      // Another app edits the item after the read.
      raw.ciphers[0].favorite = !raw.ciphers[0].favorite;
      return row;
    };
    assert.equal((await change("archive", { id })).reason, "changed");
    assert.deepEqual(upstream.requests, []);
    assert.equal(receipts.count(), 0);
  }));

test("Deleted records stay deleted, and an ended connection shows none", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, deps, sync, upstream, receipts, all } = await start(
      t,
      "v1",
      enrollment,
    );
    // The owner deletes the records while a change is on its way.
    upstream.before = () => receipts.clear();
    assert.equal((await change("archive", { id })).status, "done");
    assert.equal(receipts.count(), 0);
    upstream.before = null;
    assert.equal((await change("unarchive", { id })).status, "done");
    // The owner deletes them while the result is being written.
    const { settle } = receipts;
    receipts.settle = async (...args) => {
      const row = await settle.apply(receipts, args);
      receipts.clear();
      return row;
    };
    assert.equal((await change("archive", { id })).status, "done");
    assert.equal(receipts.count(), 0);
    delete receipts.settle;
    assert.equal((await change("unarchive", { id })).status, "done");
    const before = await list();
    // A revocation during a read withholds the page.
    const { list: read } = receipts;
    receipts.list = async (...args) => {
      const page = await read.apply(receipts, args);
      assert.ok(deps.store.revoke(sync.id));
      return page;
    };
    await assert.rejects(list(), denied);
    delete receipts.list;
    all.journal.clear();
    await assert.rejects(list(), denied);
    assert.equal(receipts.count(), 1);
    // A new enrollment of the same user lists the old records again.
    const enrolled = (userId) => ({
      status: () => ({ id: "new" }),
      load: async () => ({
        id: "new",
        phase: "active",
        value: { enrollment: { metadata: { userId } } },
      }),
    });
    const listed = async (userId) => {
      const deps = { store: enrolled(userId), receipts };
      return (await readTool("list_changes", {}, (input) => readReceipts(deps, input))).changes;
    };
    assert.deepEqual(await listed(enrollment.metadata.userId), before);
    assert.deepEqual(await listed(crypto.randomUUID()), []);
  }));

test("One alarm is set for whatever is due first", async () => {
  let scheduled = null;
  const writes = [];
  const storage = {
    getAlarm: async () => scheduled,
    setAlarm: async (time) => writes.push((scheduled = time)),
    deleteAlarm: async () => writes.push((scheduled = null)),
  };
  const times = [null, 3000, null];
  const alarm = new Alarm(
    storage,
    times.map((_, index) => async () => times[index]),
  );
  for (const [index, time, next] of [
    [0, 2000, 2000],
    // A later time never replaces an earlier one.
    [2, 2500, 2000],
    // What was due first is done, for example an enrollment.
    [0, null, 2500],
    [2, null, 3000],
    [1, null, null],
  ]) {
    times[index] = time;
    await alarm.run();
    assert.equal(scheduled, next);
  }
  assert.deepEqual(writes, [2000, 2500, 3000, null]);
  // A failed run does not stop the next one, and two at once end with the newer state.
  times[0] = 1000;
  const first = alarm.run();
  times[0] = 500;
  await Promise.all([first, alarm.run()]);
  assert.equal(scheduled, 500);
  storage.getAlarm = lose;
  await assert.rejects(alarm.run());
  await alarm.follow();
  storage.getAlarm = async () => scheduled;
  times[0] = 400;
  await alarm.run();
  assert.equal(scheduled, 400);
  // A broken task is reported, but holds up none of the others.
  const broken = new Alarm(storage, [lose, async () => 300]);
  await assert.rejects(broken.run(), { message: "Connection lost" });
  assert.equal(scheduled, 300);
});

const memory = () => {
  const values = new Map();
  const put = (name, value) => void values.set(name, value);
  return { kv: { get: (name) => values.get(name), put, delete: (name) => values.delete(name) } };
};
const minute = 60_000;

test("The alarm finds out what became of a change without an answer", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, all, upstream } = await start(t, "v1", enrollment);
    const settling = new Settling(memory(), all);
    assert.equal(await settling.next(), null);
    upstream.before = lose;
    assert.equal((await change("archive", { id })).status, "unknown");
    const sentAt = Date.parse((await list())[0].sentAt);
    assert.equal(await settling.next(), sentAt + minute);
    // Nothing happens before its time.
    await settling.run();
    assert.equal((await list())[0].status, "unknown");
    t.mock.method(Date, "now", () => sentAt + minute);
    const sent = upstream.requests.length;
    await settling.run();
    assert.deepEqual([(await list())[0].status, await settling.next()], ["not-applied", null]);
    // It only reads. A change is never sent again.
    assert.equal(upstream.requests.length, sent);
  }));

test("The attempts get rarer until somebody has read the account", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, all, upstream } = await start(t, "v1", enrollment);
    const followed = [];
    const account = { lost: async () => false, change: lose };
    const follow = async () => followed.push(await settling.next());
    const settling = new Settling(memory(), { ...all, account, follow });
    upstream.before = lose;
    await change("archive", { id });
    const sentAt = Date.parse((await list())[0].sentAt);
    let now = sentAt + minute;
    t.mock.method(Date, "now", () => now);
    await settling.resume();
    assert.deepEqual(followed, []);
    const waits = [];
    for (let attempt = 0; attempt < 12; attempt += 1) {
      await settling.run();
      waits.push((await settling.next()) - now);
      now += waits.at(-1);
    }
    assert.deepEqual(
      waits.slice(0, 4),
      [1, 2, 4, 8].map((factor) => factor * minute),
    );
    assert.equal(waits.at(-1), 6 * 60 * minute);
    assert.equal((await list())[0].status, "unknown");
    // Then it is due at once.
    await settling.resume();
    await settling.resume();
    assert.deepEqual(followed, [sentAt + minute]);
  }));

test("Settling never spends the credential that keeps the connection", (t) =>
  compare("v1", async ({ enrollment }) => {
    const { change, list, id, all, snapshot, upstream, ...rest } = await start(t, "v1", enrollment);
    const settling = new Settling(memory(), all);
    upstream.before = lose;
    await change("archive", { id });
    const { value } = await all.store.load();
    t.mock.method(Date, "now", () => value.session.expiresAt - minute + 1);
    let reads = 0;
    rest.sync.upstream.onRead = () => (reads += 1);
    await settling.run();
    assert.equal((await list())[0].status, "unknown");
    const after = (await all.store.load()).value;
    assert.deepEqual([after.session, reads], [value.session, 0]);
    // A client's read may refresh the session, and tells that it did.
    await snapshot();
    assert.notDeepEqual((await all.store.load()).value.session, value.session);
    assert.equal(reads, 1);
    await settling.run();
  }));

function store(t) {
  const storage = database(t);
  const { sql } = storage;
  const key = randomBytes(32).toString("base64url");
  const receipts = new Receipts(storage, key);
  const add = async (user, sent, more = {}) => {
    const id = crypto.randomUUID();
    const value = {
      operation: "archive",
      target: crypto.randomUUID(),
      status: "done",
      own: true,
      before: "2026-01-01T00:00:00Z",
      after: "2026-01-02T00:00:00Z",
      ...more,
    };
    receipts.insert(await receipts.seal({ id, user, sent, value }));
    return id;
  };
  return { storage, sql, key, receipts, add };
}

test("Records are protected at rest and bound to their user and time", async (t) => {
  const { storage, sql, receipts, add } = store(t);
  const user = crypto.randomUUID();
  await add(user, Date.now());
  assert.ok(!JSON.stringify(sql.exec("SELECT * FROM receipt").toArray()).includes("archive"));
  assert.equal((await receipts.list(user, null, null)).changes.length, 1);
  const other = crypto.randomUUID();
  assert.deepEqual((await receipts.list(other, null, null)).changes, []);
  for (const [column, value] of [
    ["user", other],
    ["target", other],
    ["sent", Date.now() - 1000],
  ]) {
    const [row] = sql.exec("SELECT * FROM receipt").toArray();
    sql.exec(`UPDATE receipt SET ${column}=?`, value);
    await assert.rejects(receipts.list(column === "user" ? other : user, null, null), denied);
    sql.exec(`UPDATE receipt SET ${column}=?`, row[column]);
  }
  const foreign = new Receipts(storage, randomBytes(32).toString("base64url"));
  await assert.rejects(foreign.list(user, null, null), denied);
});

test("Records come in pages, newest first, and expire after one year", async (t) => {
  const { receipts, add } = store(t);
  const user = crypto.randomUUID();
  const now = Date.now();
  const added = [];
  for (let index = 0; index < 60; index++)
    added.unshift(await add(user, now - 60_000 + Math.floor(index / 3)));
  const source = ({ id, before }) => receipts.list(user, id, before);
  const first = await readTool("list_changes", {}, source);
  assert.equal(first.changes.length, 50);
  const second = await readTool("list_changes", { before: first.nextBefore }, source);
  assert.equal(second.nextBefore, null);
  const seen = [...first.changes, ...second.changes].map(({ operationId }) => operationId);
  assert.deepEqual(seen.toSorted(), added.toSorted());
  assert.equal(new Set(seen).size, 60);
  await assert.rejects(receipts.list(user, null, crypto.randomUUID()), denied);
  const old = await add(user, now - retention);
  const { changes } = await receipts.list(user, null, seen.at(-1));
  assert.deepEqual(changes, []);
  assert.equal(receipts.count(), 61);
  assert.equal(receipts.expire(), now - 60_000 + retention);
  assert.equal(receipts.count(), 60);
  assert.equal(await receipts.settle(old, { status: "done" }), null);
  receipts.clear();
  assert.equal(receipts.expire(), null);
});

test("The MCP Worker accepts only closed records and typed requests", async () => {
  const id = crypto.randomUUID();
  const change = {
    id: crypto.randomUUID(),
    sentAt: 0,
    operation: "archive",
    target: id,
    status: "done",
    own: true,
    before: null,
    after: null,
  };
  const reply =
    (patch, more = false) =>
    async () => ({ changes: [{ ...change, ...patch }], more });
  assert.equal((await readTool("list_changes", { id }, reply({}))).changes.length, 1);
  for (const patch of [
    { name: "Private" },
    { operation: "delete" },
    { status: "refused" },
    { status: "unknown" },
    { target: crypto.randomUUID() },
  ])
    await assert.rejects(readTool("list_changes", { id }, reply(patch)));
  await assert.rejects(readTool("list_changes", { id }, async () => null));
  await assert.rejects(readTool("list_changes", {}, async () => ({ changes: [], more: true })));
  for (const args of [{ id: "x" }, { snapshot: "a".repeat(64) }, { before: id + "x" }])
    await assert.rejects(readTool("list_changes", args, reply({})));
});
