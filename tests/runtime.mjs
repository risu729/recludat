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

function output(worker, bindings, name = "recludat-" + worker, runtime = dev) {
  const path = resolve(`workers/${worker}/.cloudflare/output/v1/workers/default`);
  const config = JSON.parse(readFileSync(path + "/worker.config.json", "utf8"));
  assert.equal(config.name, "recludat-" + worker);
  assert.equal(config.workersDev, false);
  assert.equal(config.previewUrls, false);
  assert.equal(config.compatibilityDate, compatibilityDate);
  assert.equal(config.routes, undefined);
  // Only the MCP Worker has a host, and only in a build that names it.
  const { MCP_HOST: host } = process.env;
  assert.deepEqual(config.domains, worker === "mcp" && host ? [host] : undefined);
  // Check the release contract before substituting synthetic local bindings.
  // The private protocol fixtures run without any connected owner account.
  const env = { ...config.env };
  // Only a build with a Vaultwarden server pins one, and only in Sync.
  const { VAULTWARDEN_ORIGIN: pinned } = process.env;
  assert.deepEqual(env.VAULTWARDEN_ORIGIN, worker === "sync" && pinned ? text(pinned) : undefined);
  delete env.VAULTWARDEN_ORIGIN;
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
          INGEST: service("recludat-vault", "SyncIngress"),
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
          }
        : {
            PROVIDER: {
              ...service("recludat-sync", "Refresh"),
              props: { consumer: "recludat-vault", scope: "source-v1" },
            },
          },
  );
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
    assert.deepEqual(config.exports[worker === "vault" ? "VaultState" : "SyncState"], {
      type: "durable-object",
      storage: "sqlite",
    });
    assert.deepEqual(config.exports.Enrollment, { type: "worker" });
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

export { output, service, fixture, text };
