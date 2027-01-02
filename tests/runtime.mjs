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
const secrets = [
  "PROTECTION_KEY",
  "MCP_HOST",
  "ACCESS_ISSUER",
  "ACCESS_AUDIENCE",
  "ENROLL_AUDIENCE",
  "OWNER_SUBJECT",
  "LOGIN_WORKERS",
];
const former = [
  {
    type: "worker",
    worker: "recludat-vault",
    exportName: "Export",
    props: { consumer: "recludat", scope: "export-v1" },
  },
  { type: "oidc-token", audience: "recludat-vault/export-v1" },
];
const service = (worker, exportName) => ({ type: "worker", worker, exportName });
const text = (value) => ({ type: "text", value });

/** The Worker as built, with synthetic values for its settings. */
function output(bindings, name = "recludat", runtime = dev) {
  const path = resolve("workers/recludat/.cloudflare/output/v1/workers/default");
  const config = JSON.parse(readFileSync(path + "/worker.config.json", "utf8"));
  assert.equal(config.name, "recludat");
  assert.equal(config.workersDev, false);
  assert.equal(config.previewUrls, false);
  assert.equal(config.compatibilityDate, compatibilityDate);
  // Logs, but no traces.
  assert.deepEqual(config.observability, {
    enabled: true,
    redactQueryString: true,
    traces: { enabled: false },
  });
  // Requests to the server that the owner names stay public ones.
  assert.deepEqual(config.compatibilityFlags, ["global_fetch_strictly_public"]);
  // No build declares a host.
  assert.equal(config.routes, undefined);
  assert.equal(config.domains, undefined);
  const none = "0".repeat(32);
  const { CLOUDFLARE_ACCOUNT_ID = none, LUSTRET_WORKER_ID } = process.env;
  // Check the release contract before substituting synthetic local bindings.
  // The private protocol fixtures run without any connected owner account.
  const env = { ...config.env };
  for (const key of secrets) {
    assert.deepEqual(env[key], { type: "secret" });
    delete env[key];
  }
  assert.deepEqual([env.FORMER, env.FORMER_TOKEN], former);
  // Only the test of the move has a former Worker.
  delete env.FORMER;
  delete env.FORMER_TOKEN;
  assert.deepEqual(env, {
    ASSETS: { type: "assets" },
    ACCOUNT_ID: text(CLOUDFLARE_ACCOUNT_ID),
    LUSTRET_WORKER_ID: text(LUSTRET_WORKER_ID || none),
  });
  assert.equal(config.triggers, undefined);
  assert.deepEqual(config.assets, { htmlHandling: "none", runWorkerFirst: true });
  assert.deepEqual(readdirSync(path + "/assets"), ["enroll"]);
  assert.deepEqual(readdirSync(path + "/assets/enroll").sort(), [
    "index.html",
    "index.mjs",
    "provider-worker.mjs",
    "provider.wasm",
    "style.css",
  ]);
  // Exact, so that an entrypoint for a test cannot slip in.
  assert.deepEqual(config.exports, {
    Browser: { type: "worker" },
    WorkerLogin: { type: "worker" },
    Vault: { type: "durable-object", storage: "sqlite" },
  });
  const modulesRoot = path + "/bundle";
  const { mainModule } = config.manifest;
  const modules = {
    [mainModule]: { type: "esm", contents: readFileSync(modulesRoot + "/" + mainModule, "utf8") },
  };
  for (const [file, module] of Object.entries(config.manifest.modules)) {
    assert.equal(module.type, "wasm");
    modules[file] = { type: "wasm", contents: readFileSync(modulesRoot + "/" + file) };
  }
  assert.equal(Object.keys(modules).length, 2);
  return {
    config: {
      name,
      compatibilityDate,
      compatibilityFlags: config.compatibilityFlags,
      manifest: { modulesRoot, modules, mainModule },
      assets: { ...config.assets, directory: path + "/assets", hasUserWorker: true },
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
