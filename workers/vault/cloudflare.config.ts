import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/vault.mjs" with { type: "cf-worker" };

// The production release supplies the IDs. Other builds recognize no caller.
const none = "0".repeat(32);
const { CLOUDFLARE_ACCOUNT_ID = none, MCP_WORKER_ID = none } = process.env;

export default defineConfig({
  worker: {
    name: "recludat-vault",
    entrypoint,
    compatibilityDate: "2026-12-17",
    workersDev: false,
    previewUrls: false,
    exports: {
      SyncIngress: exports.worker(),
      Pateat: exports.worker(),
      Management: exports.worker(),
      Changes: exports.worker(),
      Enrollment: exports.worker(),
      VaultState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      ACCOUNT_ID: bindings.text(CLOUDFLARE_ACCOUNT_ID),
      MCP_WORKER_ID: bindings.text(MCP_WORKER_ID),
      PROVIDER: bindings.worker({
        worker: "recludat-sync",
        exportName: "Refresh",
        props: { consumer: "recludat-vault", scope: "source-v1" },
      }),
      SOURCE_TOKEN: bindings.oidcToken({ audience: "recludat-sync/source-v1" }),
    },
  },
});
