// Items and folders as the provider held them just before Recludat replaced a
// value, with what was written. The old item stays encrypted with the account key
// inside the protection of the row.
import { maxVersion, protect, unprotect } from "../protection.mjs";
import { retention } from "../retention.mjs";
import { generation } from "../ticket.mjs";
import { check, exact } from "../wire.mjs";

// Ten full records take little memory at once.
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
  }
  // Independent of the enrollment generation. A version outlives a revoke,
  // because a lost provider refresh can only end in a new enrollment.
  #purpose({ id, user, item, saved }) {
    return JSON.stringify(["version-v2", id, user, item, saved]);
  }
  /**
   * Store before sending the replacement. A failure here must stop the write. `item`
   * is the encrypted item or folder, `op` the operation, `written` its targets and
   * `source` the version that it restores, or null.
   */
  async save({ id, userId, itemId, item, op, written, source = null }) {
    generation(id);
    owned(userId, itemId);
    check(item.id.toLowerCase() === itemId && !item.organizationId);
    const row = { id, user: userId, item: itemId, saved: Date.now() };
    check((await this.#insert("INSERT", row, { item, op, written, source })) > 0);
    return row.saved;
  }
  /** Takes a version with its time from a former Worker, unless it is here already. */
  async adopt({ id, userId, itemId, savedAt, item, op, written, source }) {
    generation(id);
    owned(userId, itemId);
    check(item.id.toLowerCase() === itemId && Number.isSafeInteger(savedAt));
    const row = { id, user: userId, item: itemId, saved: savedAt };
    await this.#insert("INSERT OR IGNORE", row, { item, op, written, source });
  }
  async #insert(statement, row, { item, op, written, source }) {
    const value = { item: JSON.stringify(item), op, written, source };
    const body = await protect(this.#key, this.#purpose(row), value, maxVersion);
    const { rowsWritten } = this.#sql.exec(
      statement + " INTO version VALUES (?,?,?,?,?)",
      row.id,
      row.user,
      row.item,
      row.saved,
      body,
    );
    return rowsWritten;
  }
  /** Drop the copy for a write which the provider certainly did not apply. */
  discard(userId, itemId, id) {
    owned(userId, itemId);
    generation(id);
    this.#sql.exec("DELETE FROM version WHERE id=? AND user=? AND item=?", id, userId, itemId);
  }
  async #open({ body, ...row }) {
    const value = await unprotect(this.#key, this.#purpose(row), body);
    exact(value, ["item", "op", "written", "source"]);
    return { ...value, id: row.id, savedAt: row.saved, item: JSON.parse(value.item) };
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
