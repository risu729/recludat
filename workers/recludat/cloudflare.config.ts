import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./index.mjs" with { type: "cf-worker" };

// The production release supplies the IDs. Other builds recognize no caller.
const none = "0".repeat(32);
const { CLOUDFLARE_ACCOUNT_ID = none, LUSTRET_WORKER_ID } = process.env;
// The Worker that hosts managed browsers. Without it no browser gets an answer.
const lustret = LUSTRET_WORKER_ID || none;
if (!/^[0-9a-f]{32}$/u.test(lustret)) throw new Error("Invalid LUSTRET_WORKER_ID");

export default defineConfig({
  worker: {
    name: "recludat",
    entrypoint,
    compatibilityDate: "2026-12-17",
    // The owner names the provider's server. Without this flag, a request to a host
    // in this Worker's own zone would skip that host's Access and firewall rules.
    compatibilityFlags: ["global_fetch_strictly_public"],
    workersDev: false,
    previewUrls: false,
    // docs/logs.md says what the logs hold and why there are no traces. A later
    // compatibility date may turn them on together with the logs. No address
    // here has a query, but a caller could still put a secret there.
    observability: { enabled: true, redactQueryString: true, traces: { enabled: false } },
    assets: { runWorkerFirst: true, htmlHandling: "none" },
    exports: {
      Browser: exports.worker(),
      WorkerLogin: exports.worker(),
      Vault: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      PROTECTION_KEY: bindings.secret(),
      MCP_HOST: bindings.secret(),
      ACCESS_ISSUER: bindings.secret(),
      ACCESS_AUDIENCE: bindings.secret(),
      ENROLL_AUDIENCE: bindings.secret(),
      OWNER_SUBJECT: bindings.secret(),
      // It tells which services the owner uses, so no log may print it.
      LOGIN_WORKERS: bindings.secret(),
      ACCOUNT_ID: bindings.text(CLOUDFLARE_ACCOUNT_ID),
      LUSTRET_WORKER_ID: bindings.text(lustret),
      ASSETS: bindings.assets(),
      // The former Worker with the saved history, until it is deleted.
      FORMER: bindings.worker({
        worker: "recludat-vault",
        exportName: "Export",
        props: { consumer: "recludat", scope: "export-v1" },
      }),
      FORMER_TOKEN: bindings.oidcToken({ audience: "recludat-vault/export-v1" }),
    },
  },
});
