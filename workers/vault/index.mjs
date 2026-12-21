import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { ownerEntry } from "../owner.mjs";
import { AccountStore } from "../state.mjs";
import { activate, readAccount } from "./account.mjs";
import { initSync, openSnapshot } from "../../packages/provider/src/vault.ts";
import module from "../../.build/bw_client_bg.wasm";
import { identifier } from "../wire.mjs";
import { manage } from "./management.mjs";
import { publish, exchange } from "./operations.mjs";

initSync({ module });
export class VaultState extends DurableObject {
  #store;
  constructor(ctx, env) {
    super(ctx, env);
    this.#store = new AccountStore(ctx.storage, "vault", env.PROTECTION_KEY);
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
  revoke(id) {
    return this.#store.revoke(id);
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
      return await readAccount(this.#store, this.env.PROVIDER, openSnapshot, request);
    } catch {
      return null;
    }
  }
}
export class Enrollment extends ownerEntry("vault") {}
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

// Only the dedicated managed extension host can be granted this binding.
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
  async read(request) {
    try {
      const props = this.ctx.props;
      if (props?.consumer !== "recludat-mcp" || props.scope !== "read-v1") return null;
      // Only the local acceptance harness supplies CONTROL. No failed live
      // request ever switches to another data set.
      if (this.env.CONTROL && !this.env.PROTECTION_KEY)
        return await manage(
          this.env.CONTROL,
          openSnapshot,
          this.env.MANAGEMENT_CONNECTION,
          request,
        );
      return await this.ctx.exports.VaultState.getByName("primary").read(request);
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
