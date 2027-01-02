// The one connected account. Only this module asks the provider for it. It
// verifies every state before anyone can use it, and knows which one holds.
import * as compare from "../cipher.mjs";
import { refreshProvider, sendChange } from "../../enrollment/provider-sync.mjs";
import { log, timed } from "../log.mjs";
import { admitAccount, openCatalog, openProvider } from "../provider.mjs";
import { lost } from "../state.mjs";
import { check, concealed, fingerprint, parse, stampOf, step, unavailable } from "../wire.mjs";
import { Gate } from "./gate.mjs";

// How long a refresh of the session can take. After a crash in it, the spent
// credential counts as lost.
const refreshMs = 45_000;
// How long a state can be used again at most.
export const reuseMs = 5000;

// The owner's first read pins these. Later changes cannot swap accounts, KDF
// settings, key sets or security floors.
function pinOf(data) {
  const {
    binding,
    accountCryptographicState,
    kdf,
    masterPasswordUnlock,
    organizationKeys,
    minimumSecurityVersion,
  } = data;
  return fingerprint(
    JSON.stringify([
      "account-v1",
      binding,
      accountCryptographicState,
      kdf,
      masterPasswordUnlock,
      organizationKeys,
      minimumSecurityVersion,
    ]),
  );
}

// The account as the provider has it now, with the digest that names its content.
async function fetchAccount(session, options) {
  const { prepared, session: current } = await refreshProvider(session, options);
  // Read, hash and admit the account once. Every reader shares the result.
  const text = JSON.stringify(prepared);
  const digest = await fingerprint(text);
  const data = admitAccount(parse(text, 16 * 1024 * 1024), current.profile);
  return { digest, data, session: current };
}

// Opens every item once. Only a complete account can supply Pateat's catalog.
async function verify(openSnapshot, data, enrollment) {
  const whole = data.unavailableItems.length === 0;
  const { securityVersion, pages } = await step("open", async () => {
    if (whole) return await openCatalog(openSnapshot, data, enrollment);
    const selection = { op: "verify-management" };
    const provider = await openProvider(openSnapshot, data, enrollment, selection);
    provider.close();
    return provider;
  });
  check(securityVersion === enrollment.metadata.securityVersion);
  return pages;
}

/**
 * The first state of a new connection, for the owner's exact digest. An edit at
 * the provider in between ends the enrollment.
 */
export async function firstState({ fetch, openSnapshot }, { session, enrollment, digest }) {
  // Without `onRotate` a session that is about to expire is refused.
  const read = await fetchAccount(session, { fetch });
  check(read.digest === digest, "account changed");
  await verify(openSnapshot, read.data, enrollment);
  const account = await pinOf(read.data);
  return { session: read.session, enrollment, digest, account, snapshotId: crypto.randomUUID() };
}

/**
 * What a reader gets: `id` is the enrollment and `snapshotId` names the content.
 * `data` is the encrypted account, which readers share and never change. `listing`
 * has the pages of its catalog, only for who asked before a read that found a new content.
 */
function stateOf({ id, value }, data, listing) {
  const { enrollment, snapshotId, digest } = value;
  const { userId } = enrollment.metadata;
  return Object.freeze({
    keyGeneration: id,
    snapshotId,
    digest,
    userId,
    enrollment,
    data,
    listing,
  });
}

export class Account {
  #store;
  #openSnapshot;
  #fetch;
  #gate = new Gate();
  /** The stamp of the state that holds, or null. Nothing older may be answered. */
  #current = null;
  /** The last state, for readers that accept one of a given age. */
  #kept = null;
  /** The reads that run and that wait for their turn. */
  #running = null;
  #queued = null;
  #onRead;
  /** `onRead` runs after each read for a reader, which has kept the session alive. */
  constructor(store, options) {
    const { openSnapshot, fetch = globalThis.fetch.bind(globalThis), onRead } = options;
    this.#store = store;
    this.#onRead = onRead;
    this.#openSnapshot = openSnapshot;
    this.#fetch = fetch;
  }

  /** Whether an answer from this state may still leave. */
  holds(state) {
    const { id, phase } = this.#store.status();
    return (
      phase === "active" &&
      id === state.keyGeneration &&
      this.#current?.keyGeneration === id &&
      this.#current.snapshotId === state.snapshotId
    );
  }
  confirm(state) {
    check(this.holds(state), "account changed");
  }
  /** Throws unless this enrollment of this user is the connected one. */
  async expect({ keyGeneration, userId }) {
    const { id, phase, value } = await this.#store.load();
    check(phase === "active" && id === keyGeneration, "connection changed");
    check(value.enrollment?.metadata.userId === userId);
  }
  /** Whether only a new enrollment by the owner can help. */
  async lost() {
    return (await this.#store.ownerStatus()).phase !== "active";
  }
  /** Ends the connection. What still runs then gets no answer. */
  revoke(id) {
    const revoked = this.#store.revoke(id);
    if (revoked) this.#forget();
    return revoked;
  }

  /**
   * Runs `run` with a state that the provider had after this call, or with one
   * whose read started at most `maxAge` milliseconds before it. Never nest these.
   */
  async use(run, { maxAge = 0 } = {}) {
    return await this.#gate.admit(async () => {
      const state = await this.#enter(maxAge);
      try {
        return await run(state);
      } finally {
        this.#gate.leave();
      }
    });
  }
  // Every path lets the reader in before anything else can take the next turn.
  async #enter(maxAge) {
    const oldest = Date.now() - maxAge;
    // A change or a read that runs now can end the kept state.
    if (!this.#gate.busy && this.#kept?.started > oldest && this.holds(this.#kept.state)) {
      this.#gate.enter();
      return this.#kept.state;
    }
    if (this.#running?.started > oldest) return await this.#join(this.#running);
    this.#queued ??= this.#queue();
    return await this.#join(this.#queued);
  }
  async #join(read) {
    read.readers++;
    return await read.answer;
  }
  // Whoever asks before this read starts shares it.
  #queue() {
    const read = { readers: 0, started: 0 };
    read.answer = this.#gate.alone(async () => {
      this.#queued = null;
      this.#running = read;
      // The provider may fix its answer as soon as it is asked.
      read.started = Date.now();
      try {
        const state = await this.#read();
        this.#keep(state, read.started);
        this.#gate.enter(read.readers);
        this.#onRead?.();
        return state;
      } finally {
        this.#running = null;
      }
    });
    return read;
  }

  /**
   * Runs a change alone. `run` gets the only reads and the only way to send
   * something in the meantime.
   */
  async change(run) {
    return await this.#gate.admit(() =>
      this.#gate.alone(() =>
        run({
          read: (options) => this.#read(options),
          submit: (...args) => this.#submit(...args),
          renew: (state) => this.#renew(state),
        }),
      ),
    );
  }

  #forget() {
    clearTimeout(this.#kept?.timer);
    this.#kept = null;
    this.#current = null;
  }
  // The encrypted account leaves the memory as soon as nobody may reuse it. The
  // opened catalog never stays.
  #keep({ listing: _listing, ...rest }, started) {
    const state = Object.freeze(rest);
    clearTimeout(this.#kept?.timer);
    const timer = setTimeout(
      () => {
        if (this.#kept?.state === state) this.#kept = null;
      },
      Math.max(0, started + reuseMs - Date.now()),
    );
    this.#kept = { state, started, timer };
  }
  async #swap(row, value) {
    return await this.#store.swap(row, "active", value);
  }
  // The next read gets a new snapshot ID, even if the content is the same. An
  // answer that did not arrive whole can hide a change and its undoing.
  async #retire(row) {
    this.#forget();
    return await this.#swap(row, { ...row.value, retired: true });
  }
  #publish(row, data, listing) {
    const state = stateOf(row, data, listing);
    this.#current = stampOf(state);
    return state;
  }

  // Without `refresh` it fails if the session is about to expire.
  async #read({ refresh = true } = {}) {
    try {
      return await timed("provider read", {}, () => this.#latest(refresh));
    } catch (error) {
      throw concealed(error);
    }
  }
  async #latest(refresh) {
    let row = await this.#store.load();
    check(row.phase === "active" && !lost(row.value) && row.value.session, "not connected");
    let received = false;
    try {
      const { digest, data, session } = await fetchAccount(row.value.session, {
        fetch: async (url, init) => {
          if (init.method === "POST") {
            // Remove the single-use credential before the grant leaves. An
            // ambiguous refresh can only end in a new enrollment.
            const { session: _spent, ...rest } = row.value;
            row = await this.#swap(row, { ...rest, until: Date.now() + refreshMs });
          }
          check(!init.signal.aborted);
          const response = await this.#fetch(url, init);
          if (init.method === "GET" && response.status === 200) received = true;
          return response;
        },
        onRotate: refresh
          ? async (replacement) => {
              const { until: _until, ...rest } = row.value;
              row = await this.#swap(row, { ...rest, session: replacement });
              return true;
            }
          : undefined,
      });
      const { value } = row;
      check(this.#store.status().id === row.id, "connection changed");
      if (digest === value.digest && !value.retired) return this.#publish(row, data);
      if ((await pinOf(data)) !== value.account) {
        // Drop the key instead of letting a rollback re-enable this account.
        this.#forget();
        received = false;
        row = await this.#swap(row, { disabled: true });
        throw unavailable("another account or key");
      }
      const listing = await verify(this.#openSnapshot, data, value.enrollment);
      const { retired: _retired, ...rest } = value;
      const next = { ...rest, session, digest, snapshotId: crypto.randomUUID() };
      return this.#publish(await this.#swap(row, next), data, listing);
    } catch (error) {
      if (row.value.disabled) throw error;
      // Never restore a spent credential or undo another actor's revoke.
      if (!row.value.session) await this.#swap(row, { ...row.value, until: 0 });
      // An outage before any data arrived does not imply an edit.
      else if (received) await this.#retire(row);
      throw error;
    }
  }

  // Give an unchanged account a new snapshot ID. Older handles stop working.
  async #renew(state) {
    const row = await this.#store.load();
    check(row.phase === "active" && row.id === state.keyGeneration && row.value.enrollment);
    const next = { ...row.value, snapshotId: crypto.randomUUID() };
    return this.#publish(await this.#swap(row, next), state.data);
  }

  // Send one change for the exact state that was just read. The provider module
  // maps it to a fixed route. The result says only how the request ended. A fresh
  // read decides what it did. `keep` must store the item that a change is about
  // to replace.
  async #submit(state, change, keep) {
    let row;
    try {
      this.confirm(state);
      row = await this.#store.load();
      check(row.id === state.keyGeneration && row.value.session, "account changed");
      // Even a change that is undone before the next read retires every
      // selection made before it.
      row = await this.#retire(row);
    } catch (error) {
      log("change not sent", { error });
      return "refused";
    }
    // Says which status the provider refused the change with, or what failed.
    const report = (details) => log("provider refused or failed", details);
    // What the provider got to do, and what it answered.
    return await timed(
      "provider change",
      { operation: change?.op },
      () => sendChange(row.value.session, change, { compare, fetch: this.#fetch, keep, report }),
      (answer) => ({ answer }),
    );
  }
}
