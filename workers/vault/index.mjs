import { WorkerEntrypoint } from "cloudflare:workers";
import { initSync, openSnapshot } from "../../.build/bw_client.js";
import module from "../../.build/bw_client_bg.wasm";
import { identifier } from "../wire.mjs";
import { publish, exchange } from "./operations.mjs";

initSync({ module });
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
export default {
  fetch() {
    return new Response(null, { status: 404 });
  },
};
