// What Recludat sent to the provider, for one year. The journal prevents a
// second send and forgets after a day. These records only inform. They hold
// identifiers, provider revisions and the result, and no name or value.
import { log } from "../log.mjs";
import { protect, unprotect } from "../protection.mjs";
import { retention } from "../retention.mjs";
import { generation } from "../ticket.mjs";
import { check, exact } from "../wire.mjs";

const pageSize = 50;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u;
const names = ["operation", "target", "status", "own", "before", "after"];

export class Receipts {
  #sql;
  #key;
  constructor(storage, key) {
    this.#sql = storage.sql;
    this.#key = key;
    this.#sql.exec(`CREATE TABLE IF NOT EXISTS receipt (
      id TEXT PRIMARY KEY,
      user TEXT NOT NULL,
      sent INTEGER NOT NULL,
      target TEXT,
      protected TEXT NOT NULL
    )`);
    this.#sql.exec("CREATE INDEX IF NOT EXISTS receipt_time ON receipt (user, sent, id)");
  }
  // Independent of the enrollment generation, like the versions in Sync.
  #purpose({ id, user, sent }) {
    return JSON.stringify(["receipt-v1", id, user, sent]);
  }
  async #open({ body, ...row }) {
    const value = await unprotect(this.#key, "vault", this.#purpose(row), body);
    exact(value, names);
    check(value.target === row.target);
    return value;
  }
  // Encrypting takes time. The synchronous calls below then write these rows
  // in the same turn as the journal, after its check of the enrollment.
  async seal({ id, user, sent, value }) {
    generation(id);
    check(uuid.test(user) && Number.isSafeInteger(sent));
    exact(value, names);
    const row = { id, user, sent, target: value.target };
    return { ...row, body: await protect(this.#key, "vault", this.#purpose(row), value) };
  }
  /** The row with its result, or null if the owner has deleted it. */
  async settle(id, result) {
    const [row] = this.#sql
      .exec("SELECT id, user, sent, target, protected AS body FROM receipt WHERE id=?", id)
      .toArray();
    if (!row) return null;
    const value = { ...(await this.#open(row)), ...result };
    return await this.seal({ id, user: row.user, sent: row.sent, value });
  }
  insert({ id, user, sent, target, body }) {
    this.#sql.exec("INSERT INTO receipt VALUES (?,?,?,?,?)", id, user, sent, target, body);
  }
  // Never bring back a row that was deleted in the meantime.
  update({ id, target, body }) {
    this.#sql.exec("UPDATE receipt SET target=?,protected=? WHERE id=?", target, body, id);
  }
  remove(id) {
    this.#sql.exec("DELETE FROM receipt WHERE id=?", id);
  }
  /** Newest first. `before` is the ID of the last record already read. */
  async list(user, target, before) {
    const oldest = Date.now() - retention;
    let last = { sent: Number.MAX_SAFE_INTEGER, id: "" };
    if (before !== null) {
      [last] = this.#sql
        .exec("SELECT id, sent FROM receipt WHERE id=? AND user=?", before, user)
        .toArray();
      check(last);
    }
    const rows = this.#sql
      .exec(
        `SELECT id, user, sent, target, protected AS body FROM receipt
         WHERE user=? AND (? IS NULL OR target=?) AND sent>? AND (sent<? OR (sent=? AND id<?))
         ORDER BY sent DESC, id DESC LIMIT ?`,
        user,
        target,
        target,
        oldest,
        last.sent,
        last.sent,
        last.id,
        pageSize + 1,
      )
      .toArray();
    const changes = await Promise.all(
      rows
        .slice(0, pageSize)
        .map(async (row) => ({ id: row.id, sentAt: row.sent, ...(await this.#open(row)) })),
    );
    return { changes, more: rows.length > pageSize };
  }
  /** Every user's rows in the order of their IDs, for the move to one Worker. */
  async export(after) {
    const rows = this.#sql
      .exec(
        `SELECT id, user, sent, target, protected AS body FROM receipt
         WHERE id>? ORDER BY id LIMIT ?`,
        after,
        pageSize,
      )
      .toArray();
    const opened = async (row) => {
      const value = await this.#open(row).catch((error) => {
        log("change record not exported", { error });
        return null;
      });
      return { id: row.id, userId: row.user, sentAt: row.sent, value };
    };
    return await Promise.all(rows.map(opened));
  }
  count() {
    return this.#sql.exec("SELECT COUNT(*) AS total FROM receipt").one().total;
  }
  clear() {
    this.#sql.exec("DELETE FROM receipt");
  }
  /** Delete what is past its retention. Return the next expiry, or null. */
  expire() {
    this.#sql.exec("DELETE FROM receipt WHERE sent<=?", Date.now() - retention);
    const { oldest } = this.#sql.exec("SELECT MIN(sent) AS oldest FROM receipt").one();
    return oldest === null ? null : oldest + retention;
  }
}

// Reads no provider data, so an open record stays open here. The next change
// call settles it.
export async function readReceipts({ store, receipts }, input) {
  const request = structuredClone(input);
  exact(request, ["op", "id", "before"]);
  const { op, id, before } = request;
  check(op === "changes" && (id === null || (typeof id === "string" && uuid.test(id))));
  if (before !== null) generation(before);
  const { id: current, phase, value } = await store.load();
  check(phase === "active" && value.enrollment);
  const page = await receipts.list(value.enrollment.metadata.userId, id, before);
  check(store.status().id === current);
  return page;
}
