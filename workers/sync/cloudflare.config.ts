import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/sync.mjs" with { type: "cf-worker" };

// The production release supplies the IDs. Other builds recognize no caller.
const none = "0".repeat(32);
const { CLOUDFLARE_ACCOUNT_ID = none, MCP_WORKER_ID = none, VAULT_WORKER_ID = none } = process.env;

export default defineConfig({
  worker: {
    name: "recludat-sync",
    entrypoint,
    compatibilityDate: "2026-12-17",
    // The owner names the server. Without this flag, a request to a host in
    // this Worker's own zone would skip that host's Access and firewall rules.
    compatibilityFlags: ["global_fetch_strictly_public"],
    workersDev: false,
    previewUrls: false,
    // docs/logs.md says what the logs hold and why there are no traces. A later
    // compatibility date may turn them on together with the logs.
    observability: { enabled: true, traces: { enabled: false } },
    exports: {
      Refresh: exports.worker(),
      Enrollment: exports.worker(),
      SyncState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      ACCOUNT_ID: bindings.text(CLOUDFLARE_ACCOUNT_ID),
      MCP_WORKER_ID: bindings.text(MCP_WORKER_ID),
      VAULT_WORKER_ID: bindings.text(VAULT_WORKER_ID),
      INGEST: bindings.worker({ worker: "recludat-vault", exportName: "SyncIngress" }),
    },
  },
});
