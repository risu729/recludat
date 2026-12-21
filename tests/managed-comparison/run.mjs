// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 Recludat contributors. See README.md for sources and notices.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import pins from "./inputs.json" with { type: "json" };
import { records } from "./check.mjs";

assert.equal(process.platform, "linux");
assert.equal(process.arch, "x64");
assert.equal(process.versions.node, "26.15.1");
assert(process.argv.length === 4, "Pass the two prepared Git roots in Recludat, Pateat order.");

function checkout(project, path) {
  const root = realpathSync(path);
  const git = (...args) =>
    execFileSync("git", ["--no-optional-locks", "-C", root, ...args], { encoding: "utf8" }).trim();
  const { revision, sha256 } = pins[project];
  assert.match(revision, /^[a-f0-9]{40}$/u);
  assert.equal(git("rev-parse", "--show-toplevel"), root);
  assert.equal(git("rev-parse", "HEAD"), revision, project + " revision");
  assert(!git("status", "--porcelain"), project + " checkout must be clean");
  assert(Object.keys(sha256).length > 0);
  for (const [file, digest] of Object.entries(sha256)) {
    const body = readFileSync(join(root, file));
    assert.equal(createHash("sha256").update(body).digest("hex"), digest, project + "/" + file);
  }
  return root;
}

const r = checkout("recludat", process.argv[2]);
const p = checkout("pateat", process.argv[3]);
const cpu = /^Cpus_allowed_list:\s*(\d+)/mu.exec(readFileSync("/proc/self/status", "utf8"))[1];
const mounts = [];
function bind(root, target, files) {
  for (const file of files)
    mounts.push("--ro-bind", realpathSync(join(root, file)), join(target, file));
}
// Keep ignored Worker files and local settings out of the test namespace.
const modules = execFileSync(
  "git",
  [
    "--no-optional-locks",
    "-C",
    r,
    "ls-files",
    "-z",
    "workers/*.mjs",
    "enrollment/*.mjs",
    "tests/*.mjs",
  ],
  { encoding: "utf8" },
)
  .split("\0")
  .filter(Boolean);
bind(r, "/recludat", [
  "package.json",
  "node_modules",
  "packages",
  ...modules,
  ".build/bw_client.js",
  ".build/bw_client_bg.wasm",
  ".build/credential_client.js",
  ".build/credential_client_bg.wasm",
]);
bind(p, "/pateat", [
  "package.json",
  "node_modules",
  "packages/contracts",
  "packages/bitwarden",
  "apps/extension/src",
  "apps/extension/package.json",
  "apps/extension/node_modules",
]);

// Never expose production connections, home directories or Git credentials.
// Resolve the real Node binary even when the invoking command was a shim.
for (const sample of ["scan", "batch"]) {
  const child = spawnSync(
    "nice",
    [
      "-n",
      "18",
      "taskset",
      "-c",
      cpu,
      "bwrap",
      "--unshare-net",
      "--unshare-user",
      "--unshare-pid",
      "--unshare-ipc",
      "--unshare-uts",
      "--die-with-parent",
      "--ro-bind",
      "/usr/lib/x86_64-linux-gnu",
      "/usr/lib/x86_64-linux-gnu",
      "--ro-bind",
      "/usr/lib64",
      "/usr/lib64",
      "--symlink",
      "usr/lib",
      "/lib",
      "--symlink",
      "usr/lib64",
      "/lib64",
      "--ro-bind",
      realpathSync(process.execPath),
      "/node",
      "--ro-bind",
      import.meta.dirname,
      "/trial",
      ...mounts,
      "--tmpfs",
      "/tmp",
      "--proc",
      "/proc",
      "--dev",
      "/dev",
      "--tmpfs",
      "/dev/shm",
      "--clearenv",
      "--setenv",
      "HOME",
      "/tmp",
      "--setenv",
      "LANG",
      "C.UTF-8",
      "--setenv",
      "GOMAXPROCS",
      "1",
      "--setenv",
      "UV_THREADPOOL_SIZE",
      "1",
      "--chdir",
      "/recludat",
      "/node",
      "/trial/bundle.mjs",
      sample,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  if (child.error) throw child.error;
  assert.equal(child.status, 0, sample + " failed in isolation");
  assert(child.stdout.equals(records(sample)), sample + " counters differ from the recording");
  console.log(sample + " matches the recorded counters");
}
