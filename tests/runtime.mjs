import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

const compatibilityDate = "2026-12-17";
const dev = {
  outboundService: {
    type: "fetcher",
    handler: () => {
      throw new Error("Outbound HTTP disabled");
    },
  },
};
const service = (worker, exportName) => ({ type: "worker", worker, exportName });
const text = (value) => ({ type: "text", value });
const oidc = (audience) => ({ type: "oidc-token", audience });

function output(worker, bindings, name = "recludat-" + worker, runtime = dev) {
  const path = resolve(`workers/${worker}/.cloudflare/output/v1/workers/default`);
  const config = JSON.parse(readFileSync(path + "/worker.config.json", "utf8"));
  assert.equal(config.name, "recludat-" + worker);
  assert.equal(config.workersDev, false);
  assert.equal(config.previewUrls, false);
  assert.equal(config.compatibilityDate, compatibilityDate);
  // Logs, but no traces.
  assert.deepEqual(config.observability, {
    enabled: true,
    ...(worker === "mcp" ? { redactQueryString: true } : {}),
    traces: { enabled: false },
  });
  // Sync's requests to the server that the owner names stay public ones.
  assert.deepEqual(
    config.compatibilityFlags ?? [],
    worker === "sync" ? ["global_fetch_strictly_public"] : [],
  );
  // No build declares a host.
  assert.equal(config.routes, undefined);
  assert.equal(config.domains, undefined);
  const none = "0".repeat(32);
  const {
    CLOUDFLARE_ACCOUNT_ID = none,
    MCP_WORKER_ID = none,
    VAULT_WORKER_ID = none,
    LUSTRET_WORKER_ID,
    RECLUDAT_WORKER_ID = none,
    KOGANE_WORKER_IDS,
  } = process.env;
  const known = { ACCOUNT_ID: text(CLOUDFLARE_ACCOUNT_ID), MCP_WORKER_ID: text(MCP_WORKER_ID) };
  // Check the release contract before substituting synthetic local bindings.
  // The private protocol fixtures run without any connected owner account.
  const env = { ...config.env };
  const required =
    worker === "mcp"
      ? ["MCP_HOST", "ACCESS_ISSUER", "ACCESS_AUDIENCE", "ENROLL_AUDIENCE", "OWNER_SUBJECT"]
      : ["PROTECTION_KEY"];
  for (const key of required) {
    assert.deepEqual(env[key], { type: "secret" });
    delete env[key];
  }
  assert.deepEqual(
    env,
    worker === "sync"
      ? {
          ...known,
          VAULT_WORKER_ID: text(VAULT_WORKER_ID),
        }
      : worker === "mcp"
        ? {
            ASSETS: { type: "assets" },
            OWNER_SYNC: {
              ...service("recludat-sync", "Enrollment"),
              props: { consumer: "recludat-owner", scope: "enroll-v1" },
            },
            OWNER_VAULT: {
              ...service("recludat-vault", "Enrollment"),
              props: { consumer: "recludat-owner", scope: "enroll-v1" },
            },
            MANAGEMENT: {
              ...service("recludat-vault", "Management"),
              props: { consumer: "recludat-mcp", scope: "read-v1" },
            },
            CHANGES: {
              ...service("recludat-vault", "Changes"),
              props: { consumer: "recludat-mcp", scope: "write-v1" },
            },
            READ_TOKEN: oidc("recludat-vault/read-v1"),
            WRITE_TOKEN: oidc("recludat-vault/write-v1"),
            ENROLL_VAULT_TOKEN: oidc("recludat-vault/enroll-v1"),
            ENROLL_SYNC_TOKEN: oidc("recludat-sync/enroll-v1"),
          }
        : {
            PROVIDER: {
              ...service("recludat-sync", "Refresh"),
              props: { consumer: "recludat-vault", scope: "source-v1" },
            },
            ...known,
            LUSTRET_WORKER_ID: text(LUSTRET_WORKER_ID || none),
            RECLUDAT_WORKER_ID: text(RECLUDAT_WORKER_ID),
            KOGANE_WORKER_IDS: text(KOGANE_WORKER_IDS || none),
            SOURCE_TOKEN: oidc("recludat-sync/source-v1"),
          },
  );
  assert.equal(config.triggers, undefined);
  if (worker === "mcp") {
    assert.deepEqual(config.assets, { htmlHandling: "none", runWorkerFirst: true });
    assert.deepEqual(readdirSync(path + "/assets"), ["enroll"]);
    assert.deepEqual(readdirSync(path + "/assets/enroll").sort(), [
      "index.html",
      "index.mjs",
      "provider-worker.mjs",
      "provider.wasm",
      "style.css",
    ]);
  } else {
    const entrypoints = {
      vault: ["Management", "Changes", "Enrollment", "Browser", "Export", "KoganeLogin"],
      sync: ["Refresh", "Enrollment"],
    }[worker];
    // Exact, so that an entrypoint of the comparison harness cannot slip in.
    assert.deepEqual(config.exports, {
      ...Object.fromEntries(entrypoints.map((name) => [name, { type: "worker" }])),
      [worker === "vault" ? "VaultState" : "SyncState"]: {
        type: "durable-object",
        storage: "sqlite",
      },
    });
  }
  const modulesRoot = path + "/bundle";
  const { mainModule } = config.manifest;
  const modules = {
    [mainModule]: { type: "esm", contents: readFileSync(modulesRoot + "/" + mainModule, "utf8") },
  };
  for (const [file, module] of Object.entries(config.manifest.modules)) {
    assert.equal(module.type, "wasm");
    modules[file] = { type: "wasm", contents: readFileSync(modulesRoot + "/" + file) };
  }
  assert.equal(Object.keys(modules).length, worker === "vault" ? 2 : 1);
  return {
    config: {
      name,
      compatibilityDate,
      compatibilityFlags: config.compatibilityFlags,
      manifest: { modulesRoot, modules, mainModule },
      ...(config.assets
        ? { assets: { ...config.assets, directory: path + "/assets", hasUserWorker: true } }
        : {}),
      env: { ...env, ...bindings },
      exports: config.exports,
    },
    dev: runtime,
  };
}
function fixture(name, source, env) {
  const manifest = {
    mainModule: "index.mjs",
    modules: { "index.mjs": { type: "esm", contents: source } },
  };
  return { config: { name, compatibilityDate, manifest, env }, dev };
}

// The builds of tests/harness under the name of the Worker that they stand in for.
// The checks of `output` cover the production builds alone.
function harness(worker, bindings) {
  const modulesRoot = resolve(".build");
  const mainModule = "harness-" + worker + ".mjs";
  const modules = {
    [mainModule]: { type: "esm", contents: readFileSync(modulesRoot + "/" + mainModule, "utf8") },
  };
  const classes = { sync: ["Refresh"], vault: ["SyncIngress", "Pateat", "Management"] }[worker];
  const exports = Object.fromEntries(classes.map((name) => [name, { type: "worker" }]));
  if (worker === "vault") {
    const wasm = "bw_client_bg.wasm";
    modules[wasm] = { type: "wasm", contents: readFileSync(modulesRoot + "/" + wasm) };
    exports.Changes = { type: "worker" };
    exports.Enrollment = { type: "worker" };
    exports.VaultState = { type: "durable-object", storage: "sqlite" };
  }
  const manifest = { modulesRoot, modules, mainModule };
  const name = "recludat-" + worker;
  return { config: { name, compatibilityDate, manifest, env: bindings, exports }, dev };
}

export { output, service, fixture, harness, text };
