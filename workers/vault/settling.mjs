// A change whose answer was lost stays `unknown` until a fresh read of the account
// shows what became of it. The next change does that, or the alarm of the object.
import { log } from "../log.mjs";
import { settleChanges } from "./changes.mjs";
import { lostMs } from "./journal.mjs";

// The longest time between two attempts while the account cannot be read.
const patience = 6 * 60 * 60 * 1000;
/** Holds when an attempt last failed. */
const entry = "settling-failed";

export class Settling {
  #kv;
  #deps;
  /** `deps` is what a change needs. */
  constructor({ kv }, deps) {
    this.#kv = kv;
    this.#deps = deps;
  }
  /** When to look next, or null. After a failure the wait grows with the age of the change. */
  async next() {
    const { store, account, journal } = this.#deps;
    try {
      // Only a new enrollment helps then, and it starts with an empty journal.
      if (await account.lost()) return null;
      const sent = await journal.openSince(store.status().id);
      if (sent === null) return null;
      const failed = this.#kv.get(entry) ?? 0;
      const wait = Math.min(Math.max(failed - sent, lostMs), patience);
      return Math.max(sent + lostMs, failed + wait);
    } catch (error) {
      log("open changes not read", { error });
      return Date.now() + patience;
    }
  }
  async run() {
    const due = await this.next();
    if (due === null || due > Date.now()) return;
    try {
      await settleChanges(this.#deps);
      this.#kv.delete(entry);
    } catch (error) {
      this.#kv.put(entry, Date.now());
      log("open changes not settled", { error });
    }
  }
  /** Somebody has read the account, so an attempt that failed can work now. */
  async resume() {
    if (this.#kv.get(entry) === undefined) return;
    this.#kv.delete(entry);
    await this.#deps.follow();
  }
}
