import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "../../.build/mcp.mjs" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "recludat-mcp",
    entrypoint,
    compatibilityDate: "2026-12-17",
    workersDev: false,
    previewUrls: false,
    // docs/logs.md says what the logs hold and why there are no traces. A later
    // compatibility date may turn them on together with the logs. No address
    // here has a query, but a caller could still put a secret there.
    observability: { enabled: true, redactQueryString: true, traces: { enabled: false } },
    assets: { runWorkerFirst: true, htmlHandling: "none" },
    env: {
      MCP_HOST: bindings.secret(),
      ACCESS_ISSUER: bindings.secret(),
      ACCESS_AUDIENCE: bindings.secret(),
      ENROLL_AUDIENCE: bindings.secret(),
      OWNER_SUBJECT: bindings.secret(),
      ASSETS: bindings.assets(),
      OWNER_SYNC: bindings.worker({
        worker: "recludat-sync",
        exportName: "Enrollment",
        props: { consumer: "recludat-owner", scope: "enroll-v1" },
      }),
      OWNER_VAULT: bindings.worker({
        worker: "recludat-vault",
        exportName: "Enrollment",
        props: { consumer: "recludat-owner", scope: "enroll-v1" },
      }),
      MANAGEMENT: bindings.worker({
        worker: "recludat-vault",
        exportName: "Management",
        props: { consumer: "recludat-mcp", scope: "read-v1" },
      }),
      CHANGES: bindings.worker({
        worker: "recludat-vault",
        exportName: "Changes",
        props: { consumer: "recludat-mcp", scope: "write-v1" },
      }),
      READ_TOKEN: bindings.oidcToken({ audience: "recludat-vault/read-v1" }),
      WRITE_TOKEN: bindings.oidcToken({ audience: "recludat-vault/write-v1" }),
      ENROLL_VAULT_TOKEN: bindings.oidcToken({ audience: "recludat-vault/enroll-v1" }),
      ENROLL_SYNC_TOKEN: bindings.oidcToken({ audience: "recludat-sync/enroll-v1" }),
    },
  },
});
