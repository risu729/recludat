// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
// Run in a throwaway, network-isolated Linux environment with both built checkouts read-only.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { availableParallelism, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

assert.equal(availableParallelism(), 1);
assert.equal(readFileSync("/proc/net/route", "utf8").trim().split("\n").length, 1);
const sample = process.argv[2];
assert(sample === "scan" || sample === "batch");
const p = "/pateat";
const { build, version } = createRequire(resolve("package.json"))("esbuild");
assert.equal(version, "0.28.2");
const bw = createRequire(join(p, "packages/bitwarden/package.json"));
const tmp = mkdtempSync(join(tmpdir(), "catalog-"));
try {
  mkdirSync(join(tmp, ".build"));
  for (const module of ["bw_client", "credential_client"]) {
    const wasm = ".build/" + module + "_bg.wasm";
    copyFileSync(wasm, join(tmp, wasm));
  }
  const file = join(tmp, "trial.mjs");
  const output = await build({
    entryPoints: [join(import.meta.dirname, sample + ".mjs")],
    outfile: file,
    platform: "node",
    bundle: true,
    format: "esm",
    target: "es2024",
    mainFields: ["module", "main"],
    define: { "import.meta.env.MODE": JSON.stringify("production") },
    alias: {
      recludat: resolve("."),
      pateat: p,
      "@pateat/bitwarden": join(p, "packages/bitwarden/src/index.ts"),
      "@pateat/contracts": join(p, "packages/contracts/src"),
    },
    plugins: [
      {
        name: "synthetic-test-host",
        setup(plugin) {
          if (sample === "batch") {
            // Test-only seams. Leave both checkouts read-only and keep the original
            // comparison code, including disambiguation and array clearing.
            plugin.onLoad({ filter: /workers\/vault\/managed\.mjs$/ }, ({ path }) => {
              const src = readFileSync(path, "utf8");
              assert.equal(src.split("async function prepare(").length, 2);
              return { contents: src + "\nexport { prepare as prepareTrial };\n", loader: "js" };
            });
            plugin.onLoad({ filter: /login\/runtime\/choice-save\.ts$/ }, ({ path }) => {
              const src = readFileSync(path, "utf8");
              const point = 'await send(rt, live, {\n        type: "login.site.account",';
              assert.equal(src.split(point).length, 2);
              return {
                contents: src.replace(point, point.replace("send(rt,", "rt.beforeSend(send,")),
                loader: "ts",
              };
            });
          }
          plugin.onResolve({ filter: /^wxt\/browser$/ }, () => ({
            path: "browser",
            namespace: "test",
          }));
          plugin.onLoad({ filter: /.*/, namespace: "test" }, () => ({
            contents:
              "export const browser = { tabs: {sendMessage: (...args) => globalThis.compareDocument(...args)} };",
          }));
          plugin.onResolve({ filter: /^@bitwarden\/sdk-internal\// }, ({ path }) => ({
            path: pathToFileURL(bw.resolve(path)).href,
            external: true,
          }));
        },
      },
    ],
    metafile: true,
  });
  const inputs = Object.keys(output.metafile.inputs);
  for (const suffix of [
    "workers/vault/managed.mjs",
    "workers/sync/session.mjs",
    "apps/extension/src/vault/recludat-session.ts",
    "apps/extension/src/login/runtime/choice-save.ts",
    "packages/client/src/index.ts",
  ])
    assert(
      inputs.some((entry) => entry.endsWith(suffix)),
      suffix,
    );
  assert(!inputs.some((entry) => entry.includes(".reference/")));
  execFileSync(process.execPath, [file], { cwd: tmp, stdio: "inherit" });
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
