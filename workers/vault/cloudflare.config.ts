import { defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/vault.mjs" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "recludat-vault",
    entrypoint,
    compatibilityDate: "2026-12-17",
    workersDev: false,
    previewUrls: false,
    exports: { SyncIngress: exports.worker(), Pateat: exports.worker() },
  },
});
