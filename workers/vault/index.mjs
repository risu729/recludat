import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { calledBy } from "../caller.mjs";
import { authorized, ownerEntry, registration } from "../owner.mjs";
import { expireKept } from "../retention.mjs";
import { AccountStore } from "../state.mjs";
import { activate, readAccount } from "./account.mjs";
import { changeAccount } from "./changes.mjs";
import { createTurns } from "./host.mjs";
import { readHistory, readItem } from "./history.mjs";
import { Journal } from "./journal.mjs";
import { initSync, openSnapshot, prepareChange } from "../../packages/provider/src/vault.ts";
import module from "../../.build/bw_client_bg.wasm";
import { identifier } from "../wire.mjs";
import { manage } from "./management.mjs";
import { Notes } from "./notes.mjs";
import { publish, exchange } from "./operations.mjs";
import { readReceipts, Receipts } from "./receipts.mjs";

initSync({ module });
export class VaultState extends DurableObject {
  #store;
  #journal;
  #notes;
  #receipts;
  #turns = createTurns();
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "vault", env.PROTECTION_KEY);
    this.#journal = new Journal(ctx.storage, env.PROTECTION_KEY);
    this.#notes = new Notes(env.PROTECTION_KEY);
    this.#receipts = new Receipts(ctx.storage, env.PROTECTION_KEY);
  }
  status() {
    return this.#store.ownerStatus();
  }
  // Whether the token identifies the MCP Worker for this permission. For a
  // reader it also asks the same of Sync about this Worker.
  async probe(scope, token) {
    const { ACCOUNT_ID: account, MCP_WORKER_ID: worker } = this.env;
    if (!["read-v1", "write-v1", "enroll-v1"].includes(scope)) return false;
    if (!(await calledBy(token, { account, worker, audience: "recludat-vault/" + scope })))
      return false;
    if (scope !== "read-v1") return true;
    return (await this.env.PROVIDER.probe(await this.env.SOURCE_TOKEN.getToken())) === true;
  }
  async alarm() {
    await this.#store.expire(this.ctx.storage);
    await expireKept(this.#receipts, this.ctx.storage);
  }
  receiptCount() {
    return this.#receipts.count();
  }
  clearReceipts() {
    this.#receipts.clear();
    return this.#receipts.count() === 0;
  }
  async begin(expected, ticket) {
    const key = await this.#store.begin(expected, ticket);
    await this.ctx.storage.setAlarm(ticket.expiresAt);
    return key;
  }
  revoke(id) {
    const revoked = this.#store.revoke(id);
    if (revoked) this.#journal.clear();
    return revoked;
  }
  async stage(id, payload) {
    try {
      return await activate(this.#store, this.env.PROVIDER, openSnapshot, id, payload);
    } catch {
      return false;
    }
  }
  async read(request) {
    try {
      if (request.op === "changes")
        return await readReceipts({ store: this.#store, receipts: this.#receipts }, request);
      const source = this.env.PROVIDER;
      const deps = { store: this.#store, notes: this.#notes, source, openSnapshot };
      const withVersions = { history: readHistory, item: readItem }[request.op];
      return await this.#turns(() =>
        withVersions
          ? withVersions(deps, request)
          : readAccount(this.#store, source, openSnapshot, request),
      );
    } catch {
      return null;
    }
  }
  async change(request) {
    const deps = {
      store: this.#store,
      journal: this.#journal,
      notes: this.#notes,
      receipts: this.#receipts,
      source: this.env.PROVIDER,
      openSnapshot,
      prepareChange,
      scheduleExpiry: () => expireKept(this.#receipts, this.ctx.storage),
    };
    try {
      return await this.#turns(() => changeAccount(deps, request));
    } catch {
      return null;
    }
  }
}
export class Enrollment extends ownerEntry("vault") {
  // Change records outlive a revoke, so the owner needs a way to delete them.
  async receiptCount() {
    try {
      return await registration(this.ctx, "vault").receiptCount();
    } catch {
      return null;
    }
  }
  async clearReceipts() {
    try {
      return (await registration(this.ctx, "vault").clearReceipts()) === true;
    } catch {
      return false;
    }
  }
}

export class SyncIngress extends WorkerEntrypoint {
  async begin(connectionId) {
    try {
      identifier(connectionId);
      return (await this.env.CONTROL.begin(connectionId)) === true;
    } catch {
      return false;
    }
  }
  async publish(connectionId, stamp, ciphertext) {
    try {
      return await publish(this.env.CONTROL, openSnapshot, connectionId, stamp, ciphertext);
    } catch {
      return false;
    }
  }
}

// The isolated comparison harness only. Production supplies no CONTROL.
export class Pateat extends WorkerEntrypoint {
  async exchange(raw, assertion) {
    try {
      return await exchange(this.env.CONTROL, openSnapshot, raw, assertion);
    } catch {
      return null;
    }
  }
}
// Scope the management interface to a configured consumer. Binding properties
// are deployment controls. The MCP Worker authenticates the owner and applies
// the tool policy. Request arguments never select a connection or an interface.
export class Management extends WorkerEntrypoint {
  async probe(token) {
    try {
      authorized(this.ctx.props, "recludat-mcp", "read-v1");
      const account = this.ctx.exports.VaultState.getByName("primary");
      return (await account.probe("read-v1", token)) === true;
    } catch {
      return false;
    }
  }
  async read(request) {
    try {
      const props = this.ctx.props;
      if (props?.consumer !== "recludat-mcp" || props.scope !== "read-v1") return null;
      // Only the local acceptance harness supplies CONTROL. No failed live
      // request ever switches to another data set.
      if (this.env.CONTROL && !this.env.PROTECTION_KEY) {
        const connection = this.env.MANAGEMENT_CONNECTION;
        const reply = await manage(this.env.CONTROL, openSnapshot, connection, request);
        // The harness has no Sync, so no change and no version either.
        const history = { versions: [], more: false };
        return request.op === "item" ? { ...reply, history } : reply;
      }
      return await this.ctx.exports.VaultState.getByName("primary").read(request);
    } catch {
      return null;
    }
  }
}

// The only way to change the vault. It has its own binding, so that a reader's
// binding can never write. A request names one typed operation. It cannot name
// a route, ciphertext or an account.
export class Changes extends WorkerEntrypoint {
  async probe(token) {
    try {
      authorized(this.ctx.props, "recludat-mcp", "write-v1");
      const account = this.ctx.exports.VaultState.getByName("primary");
      return (await account.probe("write-v1", token)) === true;
    } catch {
      return false;
    }
  }
  async change(request) {
    try {
      authorized(this.ctx.props, "recludat-mcp", "write-v1");
      return await this.ctx.exports.VaultState.getByName("primary").change(request);
    } catch {
      return null;
    }
  }
}

export default {
  fetch() {
    return new Response(null, { status: 404 });
  },
};
