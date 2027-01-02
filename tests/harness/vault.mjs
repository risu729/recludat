// The real Vault with the entrypoints that only the comparison tests use. They read
// from CONTROL, a test double of the authority for enrollment and revocation.
import { WorkerEntrypoint } from "cloudflare:workers";
import { openSnapshot } from "../../packages/provider/src/vault.ts";
import { grant } from "../../workers/caller.mjs";
import { authorized } from "../../workers/owner.mjs";
import { manage } from "../../workers/vault/management.mjs";
import { exchange } from "../../workers/vault/operations.mjs";
import { identifier } from "../../workers/wire.mjs";
import { publish } from "./publish.mjs";

export { Changes, Enrollment, VaultState, default } from "../../workers/vault/index.mjs";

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

export class Pateat extends WorkerEntrypoint {
  async exchange(raw, assertion) {
    try {
      return await exchange(this.env.CONTROL, openSnapshot, raw, assertion);
    } catch {
      return null;
    }
  }
}

export class Management extends WorkerEntrypoint {
  async open() {
    authorized(this.ctx.props, "recludat-mcp", "read-v1");
    return grant({ read: (request) => this.#read(request) });
  }
  async #read(request) {
    try {
      const connection = this.env.MANAGEMENT_CONNECTION;
      const reply = await manage(this.env.CONTROL, openSnapshot, connection, request);
      // No Sync keeps earlier versions here.
      const history = { versions: [], more: false };
      return request.op === "item" ? { ...reply, history } : reply;
    } catch {
      return null;
    }
  }
}
