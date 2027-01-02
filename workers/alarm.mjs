import { log } from "./log.mjs";

/**
 * The one alarm of an object, set for whatever is due first. Each task removes what
 * has expired and resolves to the next time that something is due, or to null. Call
 * `run` after every write that can move such a time.
 */
export class Alarm {
  #storage;
  #tasks;
  #last = Promise.resolve();
  constructor(storage, tasks) {
    this.#storage = storage;
    this.#tasks = tasks;
  }
  // One run after the other, so that an older result never replaces a newer one.
  run() {
    const run = this.#last.then(() => this.#set());
    this.#last = run.catch(() => {});
    return run;
  }
  /** The same after a write that has succeeded in any case. */
  async follow() {
    try {
      await this.run();
    } catch (error) {
      log("alarm not set", { error });
    }
  }
  async #set() {
    const times = [];
    const errors = [];
    // One broken task must not hold up the others.
    for (const task of this.#tasks)
      try {
        times.push(await task());
      } catch (error) {
        errors.push(error);
      }
    const next = Math.min(...times.filter((time) => time !== null));
    if (next === Infinity) await this.#storage.deleteAlarm();
    else if ((await this.#storage.getAlarm()) !== next) await this.#storage.setAlarm(next);
    if (errors.length > 0) throw errors[0];
  }
}
