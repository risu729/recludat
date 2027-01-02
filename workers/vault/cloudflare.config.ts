import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/vault.mjs" with { type: "cf-worker" };

// The production release supplies the IDs. Other builds recognize no caller.
const none = "0".repeat(32);
const {
  CLOUDFLARE_ACCOUNT_ID = none,
  MCP_WORKER_ID = none,
  LUSTRET_WORKER_ID,
  RECLUDAT_WORKER_ID = none,
  KOGANE_WORKER_IDS,
} = process.env;
// The Worker that hosts managed browsers. Without it no browser gets an answer.
const lustret = LUSTRET_WORKER_ID || none;
if (!/^[0-9a-f]{32}$/u.test(lustret)) throw new Error("Invalid LUSTRET_WORKER_ID");
// Separated by commas. Without any, nobody can ask for a login.
const kogane = KOGANE_WORKER_IDS || none;
if (!/^[0-9a-f]{32}(?:,[0-9a-f]{32})*$/u.test(kogane)) throw new Error("Invalid KOGANE_WORKER_IDS");

export default defineConfig({
  worker: {
    name: "recludat-vault",
    entrypoint,
    compatibilityDate: "2026-12-17",
    workersDev: false,
    previewUrls: false,
    // docs/logs.md says what the logs hold and why there are no traces. A later
    // compatibility date may turn them on together with the logs.
    observability: { enabled: true, traces: { enabled: false } },
    exports: {
      Management: exports.worker(),
      Changes: exports.worker(),
      Enrollment: exports.worker(),
      Browser: exports.worker(),
      Export: exports.worker(),
      KoganeLogin: exports.worker(),
      VaultState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      ACCOUNT_ID: bindings.text(CLOUDFLARE_ACCOUNT_ID),
      MCP_WORKER_ID: bindings.text(MCP_WORKER_ID),
      LUSTRET_WORKER_ID: bindings.text(lustret),
      RECLUDAT_WORKER_ID: bindings.text(RECLUDAT_WORKER_ID),
      KOGANE_WORKER_IDS: bindings.text(kogane),
      PROVIDER: bindings.worker({
        worker: "recludat-sync",
        exportName: "Refresh",
        props: { consumer: "recludat-vault", scope: "source-v1" },
      }),
      SOURCE_TOKEN: bindings.oidcToken({ audience: "recludat-sync/source-v1" }),
    },
  },
});
