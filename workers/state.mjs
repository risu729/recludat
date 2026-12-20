import { check } from "./wire.mjs";
import { generation, live } from "./ticket.mjs";
import { protect, recipient, unprotect } from "./protection.mjs";

// One account per installation. Use a different namespace and protection key
// in each Worker. No replica, client-selected object name or mutable cache.
export class AccountStore {
  #sql;
  #role;
  #key;
  constructor(storage, role, key) {
    check(role === "sync" || role === "vault");
    this.#role = role;
    this.#key = key;
    this.#sql = storage.sql;
    this.#sql.exec(`CREATE TABLE IF NOT EXISTS account (
      slot INTEGER PRIMARY KEY CHECK (slot=1),
      generation TEXT NOT NULL,
      version TEXT NOT NULL,
      phase TEXT NOT NULL CHECK (phase IN ('empty','pending','active')),
      protected TEXT NOT NULL
    )`);
    this.#sql.exec(
      "INSERT OR IGNORE INTO account VALUES (1, ?, ?, 'empty','')",
      crypto.randomUUID(),
      crypto.randomUUID(),
    );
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
    const record = this.#current();
    const { id, version, phase, body } = record;
    const value =
      phase === "empty"
        ? null
        : await unprotect(this.#key, this.#role, this.#purpose(record), body);
    check(this.#current().version === version);
    return { id, version, phase, value };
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
      check(current.id === id && current.phase === phase);
      check(this.#role === "sync" ? current.value.session : current.value.enrollment);
      return { id, phase };
    } catch {
      // A broken or retired wrapping key must still allow the owner to
      // explicitly clear this generation, without disclosing its contents.
      check(this.status().id === id);
      return { id, phase: "incomplete" };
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
    const body = await protect(this.#key, this.#role, this.#purpose({ id, version, phase }), value);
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
    // Even clearing an empty half advances its generation. A delayed begin
    // or activation can never restore the previous half after this write.
    const result = this.#sql.exec(
      "UPDATE account SET generation=?,version=?,phase='empty',protected='' WHERE slot=1 AND generation=?",
      crypto.randomUUID(),
      crypto.randomUUID(),
      id,
    );
    return result.rowsWritten === 1;
  }
}
