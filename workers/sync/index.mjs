import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { authorized, ownerEntry, registration } from "../owner.mjs";
import { AccountStore } from "../state.mjs";
import { account, relay, stage, pull, confirm, submit } from "./session.mjs";
import { envelopeBytes, exact, identifier, stampOf } from "../wire.mjs";

export class SyncState extends DurableObject {
  #store;
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "sync", env.PROTECTION_KEY);
  }
  status() {
    return this.#store.ownerStatus();
  }
  alarm() {
    return this.#store.expire(this.ctx.storage);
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
}
export class Enrollment extends ownerEntry("sync") {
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
