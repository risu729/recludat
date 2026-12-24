import { bindings, defineConfig, exports } from "cf/config";
import { serverEnvironment } from "../wire.mjs";
import * as entrypoint from "../../.build/sync.mjs" with { type: "cf-worker" };

// The production release can pin one Vaultwarden server by its exact HTTPS
// origin. Without it, Sync serves Bitwarden's cloud only.
function pinned({ VAULTWARDEN_ORIGIN: origin }: NodeJS.ProcessEnv) {
  if (!origin) return {};
  try {
    if (serverEnvironment(origin).kind === "self-hosted")
      return { VAULTWARDEN_ORIGIN: bindings.text(origin) };
  } catch {
    // Name the setting below, never its value.
  }
  throw new Error("VAULTWARDEN_ORIGIN must be an exact HTTPS origin");
}

export default defineConfig({
  worker: {
    name: "recludat-sync",
    entrypoint,
    compatibilityDate: "2026-12-17",
    workersDev: false,
    previewUrls: false,
    exports: {
      Refresh: exports.worker(),
      Enrollment: exports.worker(),
      SyncState: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      ...pinned(process.env),
      INGEST: bindings.worker({ worker: "recludat-vault", exportName: "SyncIngress" }),
    },
  },
});
