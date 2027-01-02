import assert from "node:assert/strict";
import { test } from "node:test";
import { migrate, migrations } from "../workers/schema.mjs";
import { memory } from "./registered.mjs";

const versions = ({ sql }) =>
  sql
    .exec("SELECT version FROM schema_migration ORDER BY version")
    .toArray()
    .map(({ version }) => version);
const released = migrations.map((_, index) => index + 1);
const next = (sql) => sql.exec("ALTER TABLE version ADD COLUMN extra TEXT");

test("A new database gets every table once, and a restart changes nothing", (t) => {
  const storage = memory(t);
  migrate(storage);
  const { sql } = storage;
  const names = sql
    .exec("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    .toArray();
  assert.deepEqual(
    names.map(({ name }) => name),
    ["account", "journal", "receipt", "schema_migration", "version"],
  );
  const account = sql.exec("SELECT * FROM account").one();
  assert.equal(account.phase, "empty");
  migrate(storage);
  assert.deepEqual(sql.exec("SELECT * FROM account").one(), account);
  assert.deepEqual(versions(storage), released);
});

test("An older database gets only what it lacks and keeps its rows", (t) => {
  const storage = memory(t);
  migrate(storage);
  const { sql } = storage;
  sql.exec("INSERT INTO version VALUES ('a', 'b', 'c', 1, 'd')");
  migrate(storage, [...migrations, next]);
  assert.deepEqual(
    { ...sql.exec("SELECT * FROM version").one() },
    {
      id: "a",
      user: "b",
      item: "c",
      saved: 1,
      protected: "d",
      extra: null,
    },
  );
  assert.deepEqual(versions(storage), [...released, released.length + 1]);
});

test("A step that fails leaves the database as it was, and the next start tries again", (t) => {
  const storage = memory(t);
  migrate(storage);
  const broken = (sql) => {
    next(sql);
    throw new Error("Storage failed");
  };
  assert.throws(() => migrate(storage, [...migrations, broken]), /Storage failed/u);
  assert.deepEqual(versions(storage), released);
  migrate(storage, [...migrations, next]);
  assert.equal(versions(storage).length, released.length + 1);
  // Also the first time.
  const fresh = memory(t);
  assert.throws(() => migrate(fresh, [...migrations, broken]), /Storage failed/u);
  assert.deepEqual(fresh.sql.exec("SELECT name FROM sqlite_master").toArray(), []);
});

test("An older release refuses the database of a newer one", (t) => {
  const storage = memory(t);
  migrate(storage, [...migrations, next]);
  assert.throws(() => migrate(storage), { message: "unavailable" });
});
