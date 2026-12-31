import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { calledBy, forward, grant } from "../caller.mjs";
import { known, log, reported, timed } from "../log.mjs";
import { authorized, ownerEntry } from "../owner.mjs";
import { expireKept } from "../retention.mjs";
import { AccountStore } from "../state.mjs";
import { account, relay, stage, pull, confirm, lost, submit, replace, owner } from "./session.mjs";
import { VersionStore } from "./versions.mjs";
import { operations as changeOperations } from "../values.mjs";
import { check, envelopeBytes, exact, identifier, stampOf } from "../wire.mjs";

const sourceOperations = [
  "pull",
  "confirm",
  "lost",
  "submit",
  "replace",
  "versions",
  "version",
  "discard",
];

const stateOf = (exports) => exports.SyncState.getByName("primary");

export class SyncState extends DurableObject {
  #store;
  #versions;
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "sync", env.PROTECTION_KEY);
    this.#versions = new VersionStore(ctx.storage, env.PROTECTION_KEY);
  }
  // Returns the operations of one scope. The scope names the caller and the
  // audience of its token.
  async open(scope, token) {
    const { ACCOUNT_ID, MCP_WORKER_ID, VAULT_WORKER_ID } = this.env;
    const scopes = {
      "enroll-v1": [MCP_WORKER_ID, this.#enrollment()],
      "source-v1": [VAULT_WORKER_ID, this.#records()],
    };
    check(Object.hasOwn(scopes, scope));
    const [worker, operations] = scopes[scope];
    const audience = "recludat-sync/" + scope;
    check(await calledBy(token, { account: ACCOUNT_ID, workers: [worker], audience }));
    return grant(operations);
  }
  async alarm() {
    await timed("alarm", {}, async () => {
      await this.#store.expire(this.ctx.storage);
      await expireKept(this.#versions, this.ctx.storage);
    });
  }
  #enrollment() {
    const store = this.#store;
    return reported("enrollment", {
      status: () => store.ownerStatus(),
      begin: async (expected, ticket) => {
        const key = await store.begin(expected, ticket);
        await this.ctx.storage.setAlarm(ticket.expiresAt);
        return key;
      },
      relay: (id, index, payload) => relay(store, id, index, payload),
      stage: (id, payload) => stage(store, id, payload),
      revoke: (id) => store.revoke(id),
      // The connected account, for the owner to check.
      account: () => account(store),
      // Saved versions outlive a revoke, so the owner needs a way to delete them.
      versionCount: () => this.#versions.count(),
      clearVersions: () => {
        this.#versions.clear();
        return this.#versions.count() === 0;
      },
    });
  }
  #records() {
    const store = this.#store;
    const save = async (row) => {
      await this.#versions.save(row);
      await expireKept(this.#versions, this.ctx.storage);
    };
    // What the provider got to do, and what it answered.
    const change = (op, run) => {
      const operation = known(op, [...changeOperations, "update"]);
      return timed("provider change", { operation }, run, (answer) => ({ answer }));
    };
    return {
      pull: (id, format) => timed("provider read", {}, () => pull(store, id, format)),
      confirm: (id, digest, sourceId) => confirm(store, id, digest, sourceId),
      lost: (id) => lost(store, id),
      submit: (id, digest, sourceId, request) =>
        change(request?.op, () => submit(store, id, digest, sourceId, request)),
      replace: (id, digest, sourceId, request, version) =>
        change(request?.op, () => replace(store, save, id, digest, sourceId, request, version)),
      versions: async (id, itemId, before) =>
        this.#versions.list(await owner(store, id), itemId, before),
      // Null for a version that is missing, expired or unreadable.
      version: async (id, itemId, versionId) => {
        try {
          return await this.#versions.read(await owner(store, id), itemId, versionId);
        } catch (error) {
          log("kept version not read", { error });
          return null;
        }
      },
      discard: async (id, itemId, versionId) =>
        this.#versions.discard(await owner(store, id), itemId, versionId),
    };
  }
}
export class Enrollment extends ownerEntry(stateOf) {}

// The bound source for a live read is selected at deployment.
export class Refresh extends WorkerEntrypoint {
  async open(token) {
    authorized(this.ctx.props, "recludat-vault", "source-v1");
    return forward(stateOf(this.ctx.exports).open("source-v1", token), sourceOperations);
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
    } catch (error) {
      log("refresh failed", { error });
      return false;
    }
  }
}

export default {
  fetch() {
    return new Response(null, { status: 404 });
  },
};
