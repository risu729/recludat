import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Log, LogLevel, Miniflare } from "miniflare";
import { initSync } from "../.build/bw_client.js";
import { giveUp, takeOver } from "../workers/vault/former.mjs";
import { reasonOf } from "../workers/wire.mjs";
import { Receipts } from "../workers/vault/receipts.mjs";
import { VersionStore } from "../workers/vault/versions.mjs";
import { accessBindings, accessKeys, enrollment } from "./access.mjs";
import { assertClean, recorder, settled } from "./logs.mjs";
import { database } from "./registered.mjs";
import { fixture, output, service, text } from "./runtime.mjs";
import { callers, keysAddress, network, relay, signingKeys, tester } from "./signer.mjs";

initSync({ module: new WebAssembly.Module(readFileSync(".build/bw_client_bg.wasm")) });

const newKey = () => randomBytes(32).toString("base64url");
const user = crypto.randomUUID();
const byId = (rows) => rows.toSorted((left, right) => (left.id < right.id ? -1 : 1));

function version(index) {
  const id = crypto.randomUUID();
  const itemId = crypto.randomUUID();
  // The former Workers hashed the properties with a value, in the order of their names.
  const content = { id: itemId, name: "2.synthetic" + index, type: 1 };
  const base = createHash("sha256").update(JSON.stringify(content)).digest("hex");
  const item = { ...content, organizationId: null };
  const written = [{ field: "username", name: null }];
  const note = { op: "set-values", base, written, source: null };
  const savedAt = Date.now() - 1000 * index;
  return { id, userId: user, itemId, savedAt, record: JSON.stringify(item), note };
}
function change(index) {
  const target = index % 3 ? crypto.randomUUID() : null;
  const result = { status: "done", own: true, before: null, after: "2026-12-24T00:00:00Z" };
  const value = { operation: "archive", target, ...result };
  return { id: crypto.randomUUID(), userId: user, sentAt: Date.now() - index, value };
}
// What `recludat-vault` answers, in its page sizes.
const former = ({ versions, changes }) => {
  const page = (rows, size) => async (after) =>
    rows.filter(({ id }) => after === null || id > after).slice(0, size);
  return {
    versions: page(versions, 10),
    changes: page(changes, 50),
    counts: async () => ({ versions: versions.length, changes: changes.length }),
    [Symbol.dispose]() {},
  };
};
async function setup(t) {
  const values = new Map();
  const storage = {
    ...database(t),
    kv: {
      get: (name) => structuredClone(values.get(name)),
      put: (name, value) => values.set(name, structuredClone(value)),
      delete: (name) => values.delete(name),
    },
  };
  const kept = {
    versions: new VersionStore(storage, newKey()),
    receipts: new Receipts(storage, newKey()),
  };
  const rows = {
    versions: byId(Array.from({ length: 23 }, (_, index) => version(index))),
    changes: byId(Array.from({ length: 101 }, (_, index) => change(index))),
  };
  const run = (source = former(rows)) => takeOver({ storage, ...kept, open: async () => source });
  return { storage, ...kept, rows, run };
}

const because = (reason) => (error) => reasonOf(error) === reason;

test("The saved history arrives whole, with its times, and once", async (t) => {
  const { versions, receipts, rows, run } = await setup(t);
  assert.deepEqual(await run(), { versions: 23, changes: 101, unreadable: 0 });
  for (const { id, itemId, savedAt, record, note } of rows.versions) {
    const { op, written, source } = note;
    const expected = { id, savedAt, item: JSON.parse(record), op, written, source };
    assert.deepEqual(await versions.read(user, itemId, id), expected);
  }
  const listed = [];
  for (let before = null, more = true; more; before = listed.at(-1).id) {
    const page = await receipts.list(user, null, before);
    listed.push(...page.changes);
    ({ more } = page);
  }
  assert.deepEqual(
    byId(listed),
    rows.changes.map(({ id, sentAt, value }) => ({ id, sentAt, ...value })),
  );
  // What the owner deletes later does not come back.
  versions.clear();
  assert.equal(await run(), null);
  assert.equal(versions.count(), 0);
});

test("An interrupted copy continues at its last page and leaves own rows alone", async (t) => {
  const { versions, receipts, rows, run } = await setup(t);
  const own = { ...version(0), op: "archive", written: [] };
  await versions.save({ ...own, item: JSON.parse(own.record) });
  const good = former(rows);
  const asked = [];
  const failed = { name: "Error", message: "gone" };
  const gone = async () => {
    throw new Error("gone");
  };
  // Each attempt gets one page further.
  const limited = () => {
    let left = 1;
    return async (after) => {
      asked.push(after);
      return left-- > 0 ? await good.versions(after) : await gone();
    };
  };
  for (let attempt = 1; attempt < 4; attempt += 1) {
    await assert.rejects(run({ ...good, versions: limited() }), failed);
    assert.equal(versions.count(), 1 + Math.min(attempt * 10, 23));
  }
  const ends = [9, 19, 22].map((index) => rows.versions[index].id);
  assert.deepEqual(asked, [null, ends[0], ends[0], ends[1], ends[1], ends[2]]);
  await assert.rejects(run({ ...good, changes: gone }), failed);
  assert.deepEqual([versions.count(), receipts.count()], [24, 0]);
  await assert.rejects(run({ ...good, counts: gone }), failed);
  // Rows that came or went meanwhile are noticed. Then everything is read again.
  const counts = async () => ({ versions: 23, changes: 100 });
  await assert.rejects(run({ ...good, counts }), because("other number of rows"));
  assert.deepEqual(await run(), { versions: 23, changes: 101, unreadable: 0 });
  assert.deepEqual([versions.count(), receipts.count()], [24, 101]);
  assert.equal(await run(), null);
});

test("A copy with a row that has no usable value is not the last one", async (t) => {
  const { versions, receipts, rows, run } = await setup(t);
  const [first, second, third, ...rest] = rows.versions;
  const broken = [
    { ...first, record: null, note: null },
    { ...second, note: null },
    { ...third, note: { ...third.note, base: first.note.base } },
  ];
  const [lost, ...others] = rows.changes;
  const source = former({
    versions: [...broken, ...rest],
    changes: [{ ...lost, value: null }, ...others],
  });
  for (let visit = 0; visit < 2; visit += 1)
    assert.deepEqual(await run(source), { versions: 23, changes: 101, unreadable: 4 });
  assert.deepEqual([versions.count(), receipts.count()], [20, 100]);
  assert.deepEqual(await run(), { versions: 23, changes: 101, unreadable: 0 });
  assert.deepEqual([versions.count(), receipts.count()], [23, 101]);
});

test("History that the owner deletes during or after a copy does not come back", async (t) => {
  const { storage, versions, receipts, rows, run } = await setup(t);
  const good = former(rows);
  const clear = () => {
    versions.clear();
    receipts.clear();
    giveUp(storage);
  };
  const changes = async (after) => {
    const page = await good.changes(after);
    if (after !== null) clear();
    return page;
  };
  await assert.rejects(run({ ...good, changes }), because("history deleted"));
  assert.deepEqual([versions.count(), receipts.count()], [0, 0]);
  assert.equal(await run(), null);
});

test("A former Worker that does not answer ends the attempt", async (t) => {
  const { rows, run } = await setup(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const silent = { ...former(rows), versions: () => new Promise(() => {}) };
  const attempt = assert.rejects(run(silent), because("no answer in time"));
  for (let turn = 0; turn < 10; turn += 1) await Promise.resolve();
  t.mock.timers.tick(20_000);
  await attempt;
  assert.deepEqual(await run(), { versions: 23, changes: 101, unreadable: 0 });
});

test("Opening the owner page copies the history inside the Worker and shows its size", async () => {
  const rows = { versions: [version(0), version(1)], changes: [change(1)] };
  const source = `import { RpcTarget, WorkerEntrypoint } from "cloudflare:workers";
const rows = ${JSON.stringify(rows)};
class Grant extends RpcTarget {
  versions(after) { return after === null ? rows.versions : []; }
  changes(after) { return after === null ? rows.changes : []; }
  counts() { return { versions: rows.versions.length, changes: rows.changes.length }; }
}
let calls = 0;
export class Export extends WorkerEntrypoint {
  open(token) {
    calls += 1;
    if (token !== "synthetic token" || calls > 2) throw new Error("refused");
    if (calls === 1) throw new Error("private failure");
    return new Grant();
  }
}
export class Token extends WorkerEntrypoint {
  getToken() { return "synthetic token"; }
}
export default { fetch() { return new Response(null, { status: 404 }); } };`;
  const keys = (request) => (request.url === keysAddress ? signingKeys : accessKeys)(request);
  const built = output(
    {
      PROTECTION_KEY: text(newKey()),
      ...accessBindings(),
      ...callers,
      FORMER: service("former", "Export"),
      FORMER_TOKEN: service("former", "Token"),
    },
    "recludat",
    network(keys),
  );
  const { worker, events } = recorder(built);
  const object = { type: "durable-object", worker: "recludat", exportName: "Vault" };
  const mf = new Miniflare({
    log: new Log(LogLevel.ERROR),
    cf: false,
    workers: [
      built,
      worker,
      fixture("former", source, {}),
      fixture("tester", relay, { VAULT: object }),
    ],
  });
  try {
    const call = await tester(mf);
    const token = await enrollment();
    const saved = async () =>
      (
        await call({
          target: "VAULT",
          state: true,
          token,
          method: "owner",
          args: [{ op: "saved" }],
        })
      ).answer;
    // A failed copy does not hide the page, and the next visit tries again.
    assert.deepEqual(await saved(), { versions: 0, changes: 0 });
    const both = await Promise.all([saved(), saved()]);
    for (const shown of both) assert.deepEqual(shown, { versions: 2, changes: 1 });
    assert.deepEqual(await saved(), { versions: 2, changes: 1 });
    await saved();
    await settled(events);
    const secrets = ["synthetic token", "private failure", user, rows.versions[0].itemId];
    const lines = assertClean(events, secrets).filter(
      ({ message }) => message === "former history",
    );
    const [failed, copied] = lines.map(({ ms: _ms, ...line }) => line);
    assert.equal(lines.length, 2);
    assert.ok(failed.error);
    assert.deepEqual(copied, {
      message: "former history",
      versions: 2,
      changes: 1,
      unreadable: 0,
    });
  } finally {
    await mf.dispose();
  }
});
