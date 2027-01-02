// The tables of the one Durable Object. Each entry brings the database from its
// index to the next version and is never edited after a release. A new one goes
// to the end. Cloudflare's SQLite has no `PRAGMA user_version`, so a table holds
// the versions that ran.
import { check } from "./wire.mjs";

export const migrations = [
  (sql) => {
    sql.exec(`CREATE TABLE account (
      slot INTEGER PRIMARY KEY CHECK (slot=1),
      generation TEXT NOT NULL,
      version TEXT NOT NULL,
      phase TEXT NOT NULL CHECK (phase IN ('empty','pending','active')),
      protected TEXT NOT NULL
    )`);
    sql.exec(
      "INSERT INTO account VALUES (1, ?, ?, 'empty', '')",
      crypto.randomUUID(),
      crypto.randomUUID(),
    );
    sql.exec(`CREATE TABLE journal (
      slot INTEGER PRIMARY KEY CHECK (slot=1),
      generation TEXT NOT NULL,
      protected TEXT NOT NULL
    )`);
    sql.exec("INSERT INTO journal VALUES (1, '', '')");
    sql.exec(`CREATE TABLE version (
      id TEXT PRIMARY KEY,
      user TEXT NOT NULL,
      item TEXT NOT NULL,
      saved INTEGER NOT NULL,
      protected TEXT NOT NULL
    )`);
    sql.exec("CREATE INDEX version_item ON version (user, item, saved)");
    sql.exec(`CREATE TABLE receipt (
      id TEXT PRIMARY KEY,
      user TEXT NOT NULL,
      sent INTEGER NOT NULL,
      target TEXT,
      protected TEXT NOT NULL
    )`);
    sql.exec("CREATE INDEX receipt_time ON receipt (user, sent, id)");
  },
];

/** Runs what is missing. Everything is synchronous, so no request sees half of it. */
export function migrate(storage, steps = migrations) {
  const { sql } = storage;
  storage.transactionSync(() => {
    sql.exec("CREATE TABLE IF NOT EXISTS schema_migration (version INTEGER PRIMARY KEY)");
    const { current } = sql
      .exec("SELECT COALESCE(MAX(version), 0) AS current FROM schema_migration")
      .one();
    // An older release must not write into tables that it does not know.
    check(current <= steps.length, "database of a newer release");
    for (const [index, step] of steps.entries()) {
      if (index < current) continue;
      step(sql);
      sql.exec("INSERT INTO schema_migration VALUES (?)", index + 1);
    }
  });
}
