// Remember every change before it can be sent. After a lost answer the next
// call can then find out what happened and never needs to send again. The one
// protected row holds identifiers, ciphertext fingerprints and results only.
import { protect, unprotect } from "../protection.mjs";
import { check } from "../wire.mjs";

const keepMs = 24 * 60 * 60 * 1000;
const maxEntries = 200;
// A request gives up after 30 seconds. One that still has no effect after this time
// never reached the provider or was dropped there.
export const lostMs = 60_000;

export class Journal {
  #storage;
  #sql;
  #key;
  constructor(storage, key) {
    this.#storage = storage;
    this.#sql = storage.sql;
    this.#key = key;
  }
  #purpose(id) {
    return JSON.stringify(["journal-v1", id]);
  }
  async load(id) {
    const row = this.#sql
      .exec("SELECT generation AS id, protected AS body FROM journal WHERE slot=1")
      .one();
    // An earlier enrollment's changes mean nothing to this one.
    if (row.id !== id) return [];
    return await unprotect(this.#key, this.#purpose(id), row.body);
  }
  // Entries come newest first. Results beyond the limit go before their time,
  // open entries never do. `store` holds the enrollment. The final check and the write share one
  // turn of the event loop, so a revoked enrollment never gets a new row.
  // `also` writes the matching change records in the same transaction.
  async save(store, id, entries, now = Date.now(), also = () => {}) {
    const open = entries.filter((entry) => entry.status === "unknown");
    const settled = entries.filter(
      (entry) => entry.status !== "unknown" && now - entry.sentAt < keepMs,
    );
    check(open.length < maxEntries);
    const kept = [...open, ...settled.slice(0, maxEntries - open.length)];
    const body = await protect(this.#key, this.#purpose(id), kept);
    const { id: current, phase } = store.status();
    check(current === id && phase === "active");
    this.#storage.transactionSync(() => {
      this.#sql.exec("UPDATE journal SET generation=?,protected=? WHERE slot=1", id, body);
      also();
    });
    return kept;
  }
  /** When the oldest open entry was sent, or null. */
  async openSince(id) {
    const open = (await this.load(id)).filter((entry) => entry.status === "unknown");
    return open.length > 0 ? Math.min(...open.map((entry) => entry.sentAt)) : null;
  }
  clear() {
    this.#sql.exec("UPDATE journal SET generation='',protected=NULL WHERE slot=1");
  }
}
