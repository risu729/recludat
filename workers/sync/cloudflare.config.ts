import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/sync.mjs" with { type: "cf-worker" };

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
    exports: {
      Refresh: exports.worker(),
      Enrollment: exports.worker(),
      SyncState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      INGEST: bindings.worker({ worker: "recludat-vault", exportName: "SyncIngress" }),
    },
  },
});
