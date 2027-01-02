import { check } from "./wire.mjs";
import { generation, live } from "./ticket.mjs";
import { protect, recipient, unprotect } from "./protection.mjs";

// Whether this enrollment can never read again, so that only a new one helps. Either
// the account or its keys were exchanged, or a refresh spent the only credential
// without an answer. While a refresh runs, the record has its deadline.
export const lost = ({ enrollment, session, until }) =>
  !enrollment || (!session && !(until > Date.now()));

// One account per installation. Everything about it is one protected record, the
// provider session and the key of the vault included. No replica,
// client-selected object name or mutable cache.
export class AccountStore {
  #sql;
  #key;
  constructor(storage, key) {
    this.#key = key;
    this.#sql = storage.sql;
  }
  #current() {
    const { id, version, phase, body } = this.#sql
      .exec("SELECT generation AS id, version, phase, protected AS body FROM account WHERE slot=1")
      .one();
    generation(id);
    generation(version);
    return { id, version, phase, body };
  }
  #purpose({ id, version, phase }) {
    return JSON.stringify(["primary-v1", id, version, phase]);
  }
  async load() {
    for (;;) {
      const record = this.#current();
      const { id, version, phase, body } = record;
      const value =
        phase === "empty" ? null : await unprotect(this.#key, "vault", this.#purpose(record), body);
      // Another request may have written meanwhile. Then read again.
      if (this.#current().version === version) return { id, version, phase, value };
    }
  }
  status() {
    const { id, phase } = this.#current();
    return { id, phase };
  }
  async ownerStatus() {
    const { id, phase } = this.status();
    if (phase !== "active") return { id, phase };
    try {
      const current = await this.load();
      check(current.id === id && current.phase === phase && !lost(current.value));
      return { id, phase };
    } catch {
      // A broken or retired wrapping key must still allow the owner to
      // explicitly clear this generation, without disclosing its contents.
      check(this.status().id === id);
      return { id, phase: "unusable" };
    }
  }
  async expire(storage) {
    const prior = this.status();
    if (prior.phase !== "pending") return;
    const current = await this.load();
    if (current.phase !== "pending" || current.id !== prior.id) return;
    const expiry = current.value.ticket.expiresAt;
    if (Date.now() < expiry) {
      await storage.setAlarm(expiry);
      return;
    }
    // Compare the exact revision so an alarm cannot clear an activation
    // which committed while the protected pending record was opening.
    this.#sql.exec(
      "UPDATE account SET generation=?,version=?,phase='empty',protected='' WHERE slot=1 AND version=? AND phase='pending'",
      crypto.randomUUID(),
      crypto.randomUUID(),
      current.version,
    );
  }
  async #update(previous, id, phase, value) {
    const version = crypto.randomUUID();
    const body = await protect(this.#key, "vault", this.#purpose({ id, version, phase }), value);
    if (phase === "pending") live(value.ticket, id);
    if (previous.phase === "pending" && phase === "active") live(previous.value.ticket, id);
    // One SQL write is the linearization point. An intervening revoke,
    // competing refresh or new registration makes the previous version stale.
    const update = this.#sql.exec(
      "UPDATE account SET generation=?,version=?,phase=?,protected=? WHERE slot=1 AND version=? AND generation=? AND phase=?",
      id,
      version,
      phase,
      body,
      previous.version,
      previous.id,
      previous.phase,
    );
    check(update.rowsWritten === 1);
    return { id, version, phase, value };
  }
  async swap(previous, phase, value) {
    check(
      (previous.phase === "pending" && (phase === "pending" || phase === "active")) ||
        (previous.phase === "active" && phase === "active"),
    );
    return await this.#update(previous, previous.id, phase, value);
  }
  async begin(expected, ticket) {
    live(ticket, ticket.id);
    check(typeof this.#key === "string" && /^[a-zA-Z0-9_-]{43}$/u.test(this.#key));
    const prior = await this.load();
    check(prior.phase === "empty" && prior.id === expected && expected !== ticket.id);
    const { publicKey, privateKey } = await recipient();
    await this.#update(prior, ticket.id, "pending", { ticket, privateKey });
    return publicKey;
  }
  revoke(id) {
    generation(id);
    // Even clearing an empty account advances its generation. A delayed begin or
    // activation can never restore the previous one after this write.
    const result = this.#sql.exec(
      "UPDATE account SET generation=?,version=?,phase='empty',protected='' WHERE slot=1 AND generation=?",
      crypto.randomUUID(),
      crypto.randomUUID(),
      id,
    );
    return result.rowsWritten === 1;
  }
}
