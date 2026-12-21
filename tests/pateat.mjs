import { createRecludatBackend } from "pateat/apps/extension/src/vault/recludat";
import { createRegexRunner } from "pateat/apps/extension/src/crypto/regex";
import { createClient } from "../packages/client/src/index.ts";
export { initSync } from "../packages/client/src/index.ts";

// A trusted extension page or dedicated Worker supplies the current verified
// host context and the authenticated transport. No page message handler.
export function createManagedBackend({ connectionId, userId, server, current, exchange }) {
  const regex = createRegexRunner(
    () => new Worker(new URL("./regex-worker.mjs", import.meta.url), { type: "module" }),
  );
  const client = createClient({ connectionId, userId, exchange });
  return createRecludatBackend({ connectionId, userId, server, client, current, regex });
}
