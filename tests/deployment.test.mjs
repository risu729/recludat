import assert from "node:assert/strict";
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  applyLogs,
  builtLogs,
  checkDeployment,
  collect,
  firstRelease,
  settings,
} from "../scripts/deployment.mjs";

const account = "a".repeat(32);
const host = "mcp.example.test";
const access = { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: "synthetic" };
const env = { ...access, MCP_HOST: host };
const id = "12345678-1234-1234-1234-123456789abc";
const other = "12345678-1234-1234-1234-123456789abd";
const active = { version_id: id, percentage: 100 };
const deployment = { id: other, strategy: "percentage", versions: [active] };
const texts = {
  ACCOUNT_ID: account,
  LUSTRET_WORKER_ID: "b".repeat(32),
};
const listed = "one=" + "c".repeat(32);
const values = {
  ...Object.fromEntries(settings.map((name) => [name, "synthetic $" + name])),
  LOGIN_WORKERS: listed,
};
const released = { version: id, deployment: deployment.id, texts };
const secret = (name) => ({ type: "secret_text", name });
const bindings = [
  secret("PROTECTION_KEY"),
  ...settings.map(secret),
  ...Object.entries(texts).map(([name, text]) => ({ type: "plain_text", name, text })),
  { type: "assets", name: "ASSETS" },
  {
    type: "service",
    name: "FORMER",
    service: "recludat-vault",
    entrypoint: "Export",
    environment: "production",
  },
  { type: "oidc_token", name: "FORMER_TOKEN", audience: "recludat-vault/export-v1" },
];
const exported = {
  Browser: { type: "worker" },
  WorkerLogin: { type: "worker" },
  Vault: { type: "durable-object", storage: "sqlite" },
};
const root = "https://api.cloudflare.com/client/v4/accounts/" + account + "/workers/";
const answer = (result) => Response.json({ success: true, errors: [], result });

/** The API of an account whose Worker is released, with other results by path. */
function api(changes = {}) {
  const results = {
    "workers/recludat": { references: { domains: [] } },
    "workers/recludat/versions/latest": { id, bindings, exports: exported },
    "scripts/recludat/subdomain": { enabled: false, previews_enabled: false },
    "scripts/recludat/versions?per_page=1": { items: [{ id }] },
    "scripts/recludat/deployments?per_page=1": { deployments: [deployment] },
    ...changes,
  };
  return async (url, options) => {
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer synthetic");
    assert.ok(options.signal instanceof AbortSignal);
    assert.ok(url.startsWith(root) && Object.hasOwn(results, url.slice(root.length)), url);
    return answer(results[url.slice(root.length)]);
  };
}
const empty = {
  "scripts/recludat/deployments?per_page=1": { deployments: [] },
  "scripts/recludat/versions?per_page=1": { items: [] },
};
const before = (changes) => checkDeployment(env, undefined, api(changes));
const after = (changes, what = released) => checkDeployment(env, what, api(changes));

test("A released Worker passes before the next upload and after its own", async () => {
  await before();
  await after();
  const state = { ...exported, Vault: { ...exported.Vault, state: "created" } };
  await after({ "workers/recludat/versions/latest": { id, bindings, exports: state } });
});

test("Only the check before a release accepts a Worker that was never deployed", async () => {
  await before(empty);
  await assert.rejects(after(empty), { message: "No valid latest version" });
  await assert.rejects(
    before({ ...empty, "scripts/recludat/subdomain": { enabled: true, previews_enabled: false } }),
    { message: "Unverified development or preview URLs" },
  );
});

test("Public addresses, old uploads and split traffic stop the release", async () => {
  const path = (name) => "scripts/recludat/" + name;
  const deployed = (change) => ({
    [path("deployments?per_page=1")]: { deployments: [{ ...deployment, ...change }] },
  });
  const domains = (...names) => ({
    "workers/recludat": { references: { domains: names.map((hostname) => ({ hostname })) } },
  });
  for (const check of [before, after]) {
    await check(domains(host));
    for (const wrong of [
      { [path("subdomain")]: { enabled: true, previews_enabled: false } },
      { [path("subdomain")]: { enabled: false, previews_enabled: true } },
      { [path("subdomain")]: { enabled: false } },
      domains("other.example.test"),
      domains(host, "other.example.test"),
      { "workers/recludat": {} },
      { [path("versions?per_page=1")]: { items: [] } },
      { [path("versions?per_page=1")]: { items: [{ id: "../other" }] } },
      { [path("versions?per_page=1")]: { items: [{ id: other }] } },
      { [path("deployments?per_page=1")]: {} },
      deployed({ id: "invalid" }),
      deployed({ strategy: "unknown" }),
      deployed({ versions: [{ ...active, percentage: 99 }] }),
      deployed({ versions: [active, active] }),
      deployed({ versions: [{ ...active, version_id: other }] }),
    ])
      await assert.rejects(check(wrong), /^Error: (?:Un|No valid|The latest)/u);
  }
});

test("A released version has exactly the bindings and exports of the build", async () => {
  const latest = (change) => ({
    "workers/recludat/versions/latest": { id, bindings, exports: exported, ...change },
  });
  const without = (name) => bindings.filter((binding) => binding.name !== name);
  for (const change of [
    { id: other },
    { bindings: undefined },
    { bindings: [...bindings, null] },
    { bindings: without("PROTECTION_KEY") },
    { bindings: [...without("PROTECTION_KEY"), { name: "PROTECTION_KEY", type: "plain_text" }] },
  ])
    for (const check of [before, after])
      await assert.rejects(check(latest(change)), { message: "Unverified Worker configuration" });
  // The version that a release replaces can differ in all but the key.
  for (const change of [
    ...bindings.slice(1).map(({ name }) => ({ bindings: without(name) })),
    { bindings: [...bindings, secret("UNEXPECTED")] },
    { bindings: [...bindings, secret("OWNER_SUBJECT")] },
    { bindings: bindings.map((one) => ({ ...one, ...(one.service && { service: "other" }) })) },
    { bindings: bindings.map((one) => ({ ...one, ...(one.audience && { audience: "other" }) })) },
    { exports: undefined },
    { exports: { ...exported, Extra: { type: "worker" } } },
    { exports: { ...exported, Browser: undefined } },
    { exports: { ...exported, Vault: { type: "durable-object", storage: "kv" } } },
    { exports: { ...exported, Vault: { ...exported.Vault, state: "deleted" } } },
  ]) {
    await before(latest(change));
    await assert.rejects(after(latest(change)), { message: "Unverified Worker configuration" });
  }
  for (const name of Object.keys(texts)) {
    const wrong = { ...released, texts: { ...texts, [name]: "other" } };
    await assert.rejects(after({}, wrong), { message: "Unexpected value of " + name });
  }
  for (const wrong of [{ version: other }, { deployment: id }, { version: undefined }])
    await assert.rejects(after({}, { ...released, ...wrong }), { message: "Unexpected release" });
});

test("The release stops on unreadable metadata and tells nothing of it", async () => {
  for (const request of [
    () => {
      throw new Error("private details");
    },
    () => new Response("private details", { status: 403 }),
    () => new Response("private details"),
    () => Response.json({ success: false, result: "private details" }),
    () => Response.json({ success: true, result: {} }, { status: 206 }),
    () => Response.json({ success: true, result: {}, errors: ["private details"] }),
    () => Response.json({ success: true, result: null }),
  ])
    for (const step of [
      () => checkDeployment(env, undefined, request),
      () => firstRelease(env, request, assert.fail),
      () => applyLogs(env, builtLogs(), request),
    ])
      await assert.rejects(step, { message: "Unavailable deployment metadata" });
  for (const wrong of [
    { CLOUDFLARE_ACCOUNT_ID: "wrong" },
    { CLOUDFLARE_ACCOUNT_ID: undefined },
    { CLOUDFLARE_API_TOKEN: "" },
    ...[undefined, "", " " + host, "https://" + host, "*.example.test", host + "," + host].map(
      (name) => ({ MCP_HOST: name }),
    ),
  ])
    await assert.rejects(checkDeployment({ ...env, ...wrong }, undefined, assert.fail), {
      message: "Missing or invalid deployment configuration",
    });
});

test("The first release installs the settings and a new key only once", async (t) => {
  const keys = new Set();
  let file;
  const deploy = (path) => {
    file = path;
    const descriptor = openSync(path, "r");
    let text;
    try {
      assert.equal(fstatSync(descriptor).mode & 0o777, 0o600);
      text = readFileSync(descriptor, "utf8");
    } finally {
      closeSync(descriptor);
    }
    const { PROTECTION_KEY: key, ...rest } = JSON.parse(text);
    assert.match(key, /^[a-zA-Z0-9_-]{43}$/u);
    keys.add(key);
    assert.deepEqual(rest, values);
  };
  const all = { ...access, ...values };
  for (let run = 0; run < 2; run += 1) {
    assert.equal(await firstRelease(all, api(empty), deploy), true);
    assert.equal(existsSync(file), false);
  }
  assert.equal(keys.size, 2);
  const failing = (path) => {
    file = path;
    throw new Error("failed");
  };
  await assert.rejects(firstRelease(all, api(empty), failing), { message: "failed" });
  assert.equal(existsSync(file), false);

  // Another key would make the stored data unreadable.
  assert.equal(await firstRelease(all, api(), assert.fail), false);
  const uploaded = { ...empty, "scripts/recludat/versions?per_page=1": { items: [{ id }] } };
  await assert.rejects(firstRelease(all, api(uploaded), assert.fail), {
    message: "The Worker has a version but no deployment",
  });
  const unclear = { "scripts/recludat/deployments?per_page=1": {} };
  await assert.rejects(firstRelease(all, api(unclear), assert.fail), {
    message: "Unavailable deployments",
  });
  for (const value of [undefined, ""])
    await assert.rejects(firstRelease({ ...all, OWNER_SUBJECT: value }, api(empty), assert.fail), {
      message: "Set these production environment secrets first: OWNER_SUBJECT",
    });

  const directory = mkdtempSync(join(tmpdir(), "recludat-cf-"));
  const path = process.env.PATH;
  t.after(() => {
    process.env.PATH = path;
    rmSync(directory, { recursive: true });
  });
  process.env.PATH = directory + ":" + path;
  const log = join(directory, "log");
  const stub = (status) =>
    writeFileSync(
      join(directory, "cf"),
      `#!/bin/sh\n{ pwd; printf '%s\\n' "$@"; } > '${log}'\nexit ${status}\n`,
      { mode: 0o755 },
    );
  stub(0);
  assert.equal(await firstRelease(all, api(empty)), true);
  const [cwd, ...args] = readFileSync(log, "utf8").trim().split("\n");
  assert.ok(cwd.endsWith("/workers/recludat"));
  assert.equal(
    args.slice(0, -1).join(" "),
    "deploy --prebuilt --mode production --worker recludat --no-provision --secrets-file",
  );
  stub(1);
  await assert.rejects(firstRelease(all, api(empty)), { message: "The first release failed" });
});

test("A release sends the settings that GitHub has and stops at a wrong one", () => {
  assert.deepEqual(collect({ ...access, ...values, OTHER: "x" }), values);
  const few = { MCP_HOST: host, LOGIN_WORKERS: "none" };
  assert.deepEqual(collect({ ...few, OWNER_SUBJECT: "" }), few);
  // Otherwise the Worker would keep a list with a Worker that was taken off.
  for (const value of [undefined, ""])
    assert.throws(() => collect({ ...values, LOGIN_WORKERS: value }), /Missing LOGIN_WORKERS/u);
  for (const value of [" ", "value\n", "\tvalue"])
    assert.throws(() => collect({ ...values, OWNER_SUBJECT: value }), {
      message: "A setting has space around it: OWNER_SUBJECT",
    });
  for (const value of ["one", listed + ",", listed + "," + listed, listed.toUpperCase()])
    assert.throws(() => collect({ ...values, LOGIN_WORKERS: value }), {
      message: "Invalid LOGIN_WORKERS",
    });
});

test("A release applies the log settings of the build and reads them back", async () => {
  const run = async (built, ...answers) => {
    const sent = [];
    await applyLogs(access, built, async (url, options) => {
      assert.equal(url, root + "scripts/recludat/script-settings");
      assert.equal(options.redirect, "error");
      sent.push([options.method, options.body && JSON.parse(options.body)]);
      return answer({ logpush: false, observability: answers.shift() });
    });
    return sent;
  };
  const logs = { enabled: true, head_sampling_rate: 1, invocation_logs: true, persist: true };
  const applied = {
    enabled: true,
    head_sampling_rate: 1,
    redact_query_string: true,
    logs,
    traces: { enabled: false },
  };
  assert.deepEqual(await run(builtLogs(), applied, applied), [
    ["PATCH", { observability: applied }],
    ["GET", undefined],
  ]);
  const more = { logs: { ...logs, destinations: [] }, traces: { enabled: false, persist: true } };
  await run(builtLogs(), applied, { ...applied, ...more });
  await run(builtLogs(), applied, { ...applied, traces: undefined });
  for (const found of [
    null,
    { ...applied, head_sampling_rate: 0 },
    { ...applied, logs: { ...logs, persist: false } },
    { ...applied, logs: { ...logs, invocation_logs: false } },
    { ...applied, logs: { ...logs, destinations: ["elsewhere"] } },
    { ...applied, enabled: false },
    { ...applied, logs: { enabled: false } },
    { ...applied, traces: { enabled: true } },
    { ...applied, redact_query_string: false },
  ])
    await assert.rejects(run(builtLogs(), applied, found), { message: "Unapplied log settings" });
  for (const wrong of [
    undefined,
    { ...builtLogs(), enabled: false },
    { ...builtLogs(), redactQueryString: undefined },
    { enabled: true, redactQueryString: true },
    { ...builtLogs(), headSamplingRate: 0.5 },
  ])
    await assert.rejects(run(wrong ?? null), { message: "Unexpected log settings" });
});
