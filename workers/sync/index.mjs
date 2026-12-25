import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { calledBy } from "../caller.mjs";
import { authorized, ownerEntry, registration } from "../owner.mjs";
import { expireKept } from "../retention.mjs";
import { AccountStore } from "../state.mjs";
import { account, relay, stage, pull, confirm, submit, replace, owner } from "./session.mjs";
import { VersionStore } from "./versions.mjs";
import { envelopeBytes, exact, identifier, stampOf } from "../wire.mjs";

export class SyncState extends DurableObject {
  #store;
  #versions;
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "sync", env.PROTECTION_KEY);
    this.#versions = new VersionStore(ctx.storage, env.PROTECTION_KEY);
  }
  status() {
    return this.#store.ownerStatus();
  }
  // Whether the token identifies the one Worker that has this permission.
  async probe(scope, token) {
    const { ACCOUNT_ID: account, MCP_WORKER_ID, VAULT_WORKER_ID } = this.env;
    const callers = new Map([
      ["enroll-v1", MCP_WORKER_ID],
      ["source-v1", VAULT_WORKER_ID],
    ]);
    const worker = callers.get(scope);
    return await calledBy(token, { account, worker, audience: "recludat-sync/" + scope });
  }
  async alarm() {
    await this.#store.expire(this.ctx.storage);
    await expireKept(this.#versions, this.ctx.storage);
  }
  versionCount() {
    return this.#versions.count();
  }
  clearVersions() {
    this.#versions.clear();
    return this.#versions.count() === 0;
  }
  async begin(expected, ticket) {
    const key = await this.#store.begin(expected, ticket);
    await this.ctx.storage.setAlarm(ticket.expiresAt);
    return key;
  }
  async account() {
    try {
      return await account(this.#store);
    } catch {
      return null;
    }
  }
  revoke(id) {
    return this.#store.revoke(id);
  }
  async relay(id, index, payload) {
    try {
      return await relay(this.#store, id, index, payload);
    } catch {
      return null;
    }
  }
  async stage(id, payload) {
    try {
      return await stage(this.#store, id, payload);
    } catch {
      return false;
    }
  }
  async pull(id, format) {
    try {
      return await pull(this.#store, id, format);
    } catch {
      return null;
    }
  }
  async confirm(id, digest, sourceId) {
    try {
      return await confirm(this.#store, id, digest, sourceId);
    } catch {
      return false;
    }
  }
  async submit(id, digest, sourceId, change) {
    return await submit(this.#store, id, digest, sourceId, change);
  }
  async replace(id, digest, sourceId, change, version) {
    const save = async (row) => {
      await this.#versions.save(row);
      await expireKept(this.#versions, this.ctx.storage);
    };
    return await replace(this.#store, save, id, digest, sourceId, change, version);
  }
  async versions(id, itemId, before) {
    return await this.#versions.list(await owner(this.#store, id), itemId, before);
  }
  async version(id, itemId, versionId) {
    return await this.#versions.read(await owner(this.#store, id), itemId, versionId);
  }
  async discard(id, itemId, versionId) {
    this.#versions.discard(await owner(this.#store, id), itemId, versionId);
  }
}
export class Enrollment extends ownerEntry("sync") {
  // Saved versions outlive a revoke, so the owner needs a way to delete them.
  async versionCount() {
    try {
      return await registration(this.ctx, "sync").versionCount();
    } catch {
      return null;
    }
  }
  async clearVersions() {
    try {
      return (await registration(this.ctx, "sync").clearVersions()) === true;
    } catch {
      return false;
    }
  }
  // The connected account, for the owner to check, or null.
  async account() {
    try {
      return await registration(this.ctx, "sync").account();
    } catch {
      return null;
    }
  }
  async relay(id, index, payload) {
    try {
      return await registration(this.ctx, "sync").relay(id, index, payload);
    } catch {
      return null;
    }
  }
}
// The bound source for a live read is selected at deployment.
export class Refresh extends WorkerEntrypoint {
  #state() {
    authorized(this.ctx.props, "recludat-vault", "source-v1");
    return this.ctx.exports.SyncState.getByName("primary");
  }
  async probe(token) {
    try {
      return (await this.#state().probe("source-v1", token)) === true;
    } catch {
      return false;
    }
  }
  async pull(id, format) {
    try {
      return await this.#state().pull(id, format);
    } catch {
      return null;
    }
  }
  async confirm(id, digest, sourceId) {
    try {
      return await this.#state().confirm(id, digest, sourceId);
    } catch {
      return false;
    }
  }
  async submit(id, digest, sourceId, change) {
    try {
      return await this.#state().submit(id, digest, sourceId, change);
    } catch {
      // The request may have left before the failure.
      return "unknown";
    }
  }
  async replace(id, digest, sourceId, change, version) {
    try {
      return await this.#state().replace(id, digest, sourceId, change, version);
    } catch {
      return "unknown";
    }
  }
  async versions(id, itemId, before) {
    try {
      return await this.#state().versions(id, itemId, before);
    } catch {
      return null;
    }
  }
  async version(id, itemId, versionId) {
    try {
      return await this.#state().version(id, itemId, versionId);
    } catch {
      return null;
    }
  }
  async discard(id, itemId, versionId) {
    try {
      await this.#state().discard(id, itemId, versionId);
      return true;
    } catch {
      return false;
    }
  }
  async refresh(connectionId) {
    try {
      if (this.ctx.props?.scope || this.env.PROTECTION_KEY) return false;
      identifier(connectionId);
      // Begin marks the old generation stale before reading from the source.
      if ((await this.env.INGEST.begin(connectionId)) !== true) return false;
      const update = await this.env.SOURCE.readEncrypted(connectionId);
      exact(update, ["snapshotId", "keyGeneration", "ciphertext"]);
      const stamp = stampOf(update);
      envelopeBytes(update.ciphertext);
      return (await this.env.INGEST.publish(connectionId, stamp, update.ciphertext)) === true;
    } catch {
      return false;
    }
  }
}

export default {
  fetch() {
    return new Response(null, { status: 404 });
  },
};
