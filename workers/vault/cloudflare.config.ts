import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "../../.build/vault.mjs" with { type: "cf-worker" };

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
      PateatHost: exports.worker(),
      Management: exports.worker(),
      Changes: exports.worker(),
      Enrollment: exports.worker(),
      VaultState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      PROVIDER: bindings.worker({
        worker: "recludat-sync",
        exportName: "Refresh",
        props: { consumer: "recludat-vault", scope: "source-v1" },
      }),
    },
  },
});
