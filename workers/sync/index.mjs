import { WorkerEntrypoint } from "cloudflare:workers";
import { exact, identifier, stampOf } from "../wire.mjs";

// The only outbound binding in the deployment is Vault's narrow intake.
// An upstream client is injected in synthetic tests. No provider access has
// been enabled for production. No arbitrary URL, content or token argument.
export class Refresh extends WorkerEntrypoint {
  async refresh(connectionId) {
    try {
      identifier(connectionId);
      // Begin marks the old generation stale before reading from the source.
      if ((await this.env.INGEST.begin(connectionId)) !== true) return false;
      const update = await this.env.SOURCE.readEncrypted(connectionId);
      exact(update, ["snapshotId", "keyGeneration", "ciphertext"]);
      const stamp = stampOf(update);
      if (typeof update.ciphertext !== "string" || update.ciphertext.length > 16 * 1024 * 1024)
        return false;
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
