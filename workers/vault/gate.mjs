// Orders the work on the one account. A provider read and a change each run alone.
// What opens a state that was read runs side by side, and the next read or change
// waits for it, so that no answer fails only because the account moved on meanwhile.
import { log } from "../log.mjs";
import { check } from "../wire.mjs";

// Requests that wait or run, so that a stuck provider cannot fill the memory.
const maxRequests = 32;
// A shorter wait for a turn is not worth a line in the log.
const longWaitMs = 1000;

export class Gate {
  #requests = 0;
  #readers = 0;
  #busy = false;
  #waiting = [];
  #next() {
    if (this.#busy || this.#readers > 0 || this.#waiting.length === 0) return;
    this.#busy = true;
    this.#waiting.shift()();
  }
  /** Whether something runs alone now. */
  get busy() {
    return this.#busy;
  }
  /** Counts one request of a caller while it waits and runs. */
  async admit(run) {
    check(this.#requests < maxRequests, "too many requests wait");
    this.#requests++;
    try {
      return await run();
    } finally {
      this.#requests--;
    }
  }
  /** Runs alone. Never call this from within `run` or while holding `enter`. */
  async alone(run) {
    const ahead = this.#waiting.length + Number(this.#busy);
    const asked = Date.now();
    const { promise, resolve } = Promise.withResolvers();
    this.#waiting.push(resolve);
    this.#next();
    await promise;
    const ms = Date.now() - asked;
    if (ms >= longWaitMs) log("waited for a turn", { ahead, ms });
    try {
      return await run();
    } finally {
      this.#busy = false;
      this.#next();
    }
  }
  /** Lets this many readers in at once, also from within `alone`. Each one must leave. */
  enter(count = 1) {
    this.#readers += count;
  }
  leave() {
    this.#readers--;
    this.#next();
  }
}
