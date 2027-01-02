// Items as the provider held them just before Recludat replaced a value.
// The record stays encrypted with the account key, which Sync never has.
// Vault, which has the key, never stores a record. The note is sealed by
// Vault and opaque here: it names the written fields.
import { log } from "../log.mjs";
import { protectVersion, unprotectVersion } from "../protection.mjs";
import { retention } from "../retention.mjs";
import { generation } from "../ticket.mjs";
import { check } from "../wire.mjs";

// Ten full records stay well below the size limit of one RPC reply.
const pageSize = 10;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u;

function owned(userId, itemId) {
  check(typeof userId === "string" && uuid.test(userId));
  check(typeof itemId === "string" && uuid.test(itemId));
}

export class VersionStore {
  #sql;
  #key;
  constructor(storage, key) {
    this.#sql = storage.sql;
    this.#key = key;
    this.#sql.exec(`CREATE TABLE IF NOT EXISTS version (
      id TEXT PRIMARY KEY,
      user TEXT NOT NULL,
      item TEXT NOT NULL,
      saved INTEGER NOT NULL,
      protected TEXT NOT NULL
    )`);
    this.#sql.exec("CREATE INDEX IF NOT EXISTS version_item ON version (user, item, saved)");
  }
  // Independent of the enrollment generation. A version outlives a revoke,
  // because a lost provider refresh can only end in a new enrollment.
  #purpose({ id, user, item, saved }) {
    return JSON.stringify(["version-v1", id, user, item, saved]);
  }
  /** Store before sending the replacement. A failure here must stop the write. */
  async save({ id, userId, itemId, record, note }) {
    generation(id);
    owned(userId, itemId);
    check(typeof record === "string" && record.length > 0);
    check(typeof note === "string" && note.length > 0);
    const row = { id, user: userId, item: itemId, saved: Date.now() };
    const body = await protectVersion(this.#key, this.#purpose(row), { record, note });
    const { rowsWritten } = this.#sql.exec(
      "INSERT INTO version VALUES (?,?,?,?,?)",
      row.id,
      row.user,
      row.item,
      row.saved,
      body,
    );
    check(rowsWritten > 0);
    return row.saved;
  }
  /** Drop the copy for a write which the provider certainly did not apply. */
  discard(userId, itemId, id) {
    owned(userId, itemId);
    generation(id);
    this.#sql.exec("DELETE FROM version WHERE id=? AND user=? AND item=?", id, userId, itemId);
  }
  async #open({ body, ...row }) {
    const value = await unprotectVersion(this.#key, this.#purpose(row), body);
    return { id: row.id, savedAt: row.saved, ...value };
  }
  /** Newest first. `before` is the ID of the last version already read. */
  async list(userId, itemId, before = null) {
    owned(userId, itemId);
    let last = { saved: Number.MAX_SAFE_INTEGER, id: "" };
    if (before !== null) {
      generation(before);
      [last] = this.#sql
        .exec(
          "SELECT id, saved FROM version WHERE id=? AND user=? AND item=?",
          before,
          userId,
          itemId,
        )
        .toArray();
      check(last);
    }
    const rows = this.#sql
      .exec(
        `SELECT id, user, item, saved, protected AS body FROM version
         WHERE user=? AND item=? AND saved>? AND (saved<? OR (saved=? AND id<?))
         ORDER BY saved DESC, id DESC LIMIT ?`,
        userId,
        itemId,
        Date.now() - retention,
        last.saved,
        last.saved,
        last.id,
        pageSize + 1,
      )
      .toArray();
    const versions = [];
    for (const row of rows.slice(0, pageSize)) versions.push(await this.#open(row));
    return { versions, more: rows.length > pageSize };
  }
  async read(userId, itemId, id) {
    owned(userId, itemId);
    generation(id);
    const [row] = this.#sql
      .exec(
        `SELECT id, user, item, saved, protected AS body FROM version
         WHERE id=? AND user=? AND item=? AND saved>?`,
        id,
        userId,
        itemId,
        Date.now() - retention,
      )
      .toArray();
    check(row);
    return this.#open(row);
  }
  /** Every user's rows in the order of their IDs, for the move to one Worker. */
  async export(after) {
    const rows = this.#sql
      .exec(
        "SELECT id, user, item, saved, protected AS body FROM version WHERE id>? ORDER BY id LIMIT ?",
        after,
        pageSize,
      )
      .toArray();
    const opened = async (row) => {
      const { id, user: userId, item: itemId, saved: savedAt } = row;
      // One broken row must not hold back the others.
      const { record, note } = await this.#open(row).catch((error) => {
        log("kept version not exported", { error });
        return { record: null, note: null };
      });
      return { id, userId, itemId, savedAt, record, note };
    };
    return await Promise.all(rows.map(opened));
  }
  count() {
    return this.#sql.exec("SELECT COUNT(*) AS total FROM version").one().total;
  }
  clear() {
    this.#sql.exec("DELETE FROM version");
  }
  /** Delete what is past its retention. Return the next expiry, or null. */
  expire() {
    this.#sql.exec("DELETE FROM version WHERE saved<=?", Date.now() - retention);
    const { oldest } = this.#sql.exec("SELECT MIN(saved) AS oldest FROM version").one();
    return oldest === null ? null : oldest + retention;
  }
}
