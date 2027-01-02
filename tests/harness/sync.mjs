// Moves one encrypted snapshot from a synthetic SOURCE into the harness's Vault.
import { WorkerEntrypoint } from "cloudflare:workers";
import { envelopeBytes, exact, identifier, stampOf } from "../../workers/wire.mjs";

export class Refresh extends WorkerEntrypoint {
  async refresh(connectionId) {
    try {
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
