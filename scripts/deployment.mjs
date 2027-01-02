// Checks the Worker around a release and prepares what `cf` does not. Every
// response is read strictly. No response body, header or parser error gets into
// the job logs.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as v from "valibot";
import { loginWorkers } from "../workers/login-workers.mjs";

const directory = fileURLToPath(new URL("../workers/recludat", import.meta.url));

// The owner's infrastructure repository sets these in the `production` environment.
export const settings = [
  "MCP_HOST",
  "ACCESS_ISSUER",
  "ACCESS_AUDIENCE",
  "ENROLL_AUDIENCE",
  "OWNER_SUBJECT",
  "LOGIN_WORKERS",
];
const secrets = ["PROTECTION_KEY", ...settings];
const texts = ["ACCOUNT_ID", "LUSTRET_WORKER_ID"];

const uuid = v.pipe(v.string(), v.regex(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u));
const host = v.pipe(v.string(), v.regex(/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]+$/u));
const access = v.object({
  account: v.pipe(v.string(), v.regex(/^[0-9a-f]{32}$/u)),
  token: v.pipe(v.string(), v.nonEmpty()),
});

const off = v.object({ enabled: v.literal(false), previews_enabled: v.literal(false) });
const hosts = v.object({
  references: v.object({ domains: v.array(v.object({ hostname: v.string() })) }),
});
const list = v.object({ deployments: v.array(v.unknown()) });
const undeployed = v.object({ deployments: v.pipe(v.array(v.unknown()), v.empty()) });
// One version serves all traffic.
const active = v.object({
  deployments: v.looseTuple([
    v.object({
      id: uuid,
      strategy: v.literal("percentage"),
      versions: v.strictTuple([v.object({ version_id: uuid, percentage: v.literal(100) })]),
    }),
  ]),
});
const unused = v.object({ items: v.pipe(v.array(v.unknown()), v.empty()) });
const newest = v.object({ items: v.looseTuple([v.object({ id: uuid })]) });
const text = v.optional(v.string());
const binding = v.object({
  name: v.string(),
  type: v.string(),
  text,
  service: text,
  entrypoint: text,
  audience: text,
});
const version = v.object({ id: uuid, bindings: v.array(binding) });
const entrypoint = v.object({ type: v.literal("worker") });
// Nothing else is exported, so that an entrypoint for a test cannot slip in.
const releasedVersion = v.object({
  ...version.entries,
  exports: v.strictObject({
    Browser: entrypoint,
    WorkerLogin: entrypoint,
    Vault: v.object({
      type: v.literal("durable-object"),
      storage: v.literal("sqlite"),
      state: v.optional(v.literal("created")),
    }),
  }),
});

function read(schema, value, message) {
  const result = v.safeParse(schema, value);
  if (!result.success) throw new Error(message);
  return result.output;
}

/** Requests for the Worker's metadata, which throw unless the answer is a success. */
export function api(env, request = fetch) {
  const { account, token } = read(
    access,
    { account: env.CLOUDFLARE_ACCOUNT_ID, token: env.CLOUDFLARE_API_TOKEN },
    "Missing or invalid deployment configuration",
  );
  // The older `scripts` paths and the newer `workers` ones have different data.
  return async (resource, path = "", change = undefined) => {
    try {
      const response = await request(
        `https://api.cloudflare.com/client/v4/accounts/${account}/workers/${resource}/recludat${path}`,
        {
          method: change ? "PATCH" : "GET",
          headers: {
            Authorization: "Bearer " + token,
            ...(change && { "Content-Type": "application/json" }),
          },
          ...(change && { body: JSON.stringify(change) }),
          redirect: "error",
          signal: AbortSignal.timeout(15_000),
        },
      );
      const answer = response.status === 200 ? await response.json() : undefined;
      // The versions list can omit errors on success.
      if (answer?.success === true && answer.result && !answer.errors?.length) return answer.result;
    } catch {
      // All transport and parsing failures stop the release.
    }
    throw new Error("Unavailable deployment metadata");
  };
}

const deployments = (call) => call("scripts", "/deployments?per_page=1");

// The names, types and targets of all bindings, sorted to compare them.
const shape = (bindings) =>
  bindings
    .map(({ name, type, service, entrypoint: target, audience }) =>
      [name, type, service, target, audience].filter(Boolean).join(" "),
    )
    .sort();
const key = "PROTECTION_KEY secret_text";
const expected = shape([
  ...secrets.map((name) => ({ name, type: "secret_text" })),
  ...texts.map((name) => ({ name, type: "plain_text" })),
  { name: "ASSETS", type: "assets" },
  { name: "FORMER", type: "service", service: "recludat-vault", entrypoint: "Export" },
  { name: "FORMER_TOKEN", type: "oidc_token", audience: "recludat-vault/export-v1" },
]);

/**
 * Checks the Worker before an upload, or after it with `released`: the IDs of the
 * version and deployment, and the texts that the build received. Before its first
 * release the Worker can be empty. A version that gets replaced can have other
 * bindings and exports, but it must have the key, which the next one inherits.
 * The infrastructure repository manages the host and its route, which these
 * checks cannot see.
 */
export async function checkDeployment(env, released, request = fetch) {
  const call = api(env, request);
  const name = read(host, env.MCP_HOST, "Missing or invalid deployment configuration");
  read(off, await call("scripts", "/subdomain"), "Unverified development or preview URLs");
  const { references } = read(hosts, await call("workers"), "Unavailable custom domains");
  if (references.domains.some(({ hostname }) => hostname !== name))
    throw new Error("Unexpected custom domain");
  const current = await deployments(call);
  if (!released && v.is(undeployed, current)) return;
  const { items } = read(
    newest,
    await call("scripts", "/versions?per_page=1"),
    "No valid latest version",
  );
  const wrong = "Unverified Worker configuration";
  const latest = await call("workers", "/versions/latest");
  const found = read(released ? releasedVersion : version, latest, wrong);
  const has = shape(found.bindings);
  const complete = released ? has.join() === expected.join() : has.includes(key);
  if (found.id !== items[0].id || !complete) throw new Error(wrong);
  const message = "The latest version is not fully deployed";
  const [deployment] = read(active, current, message).deployments;
  if (deployment.versions[0].version_id !== found.id) throw new Error(message);
  if (!released) return;
  if (released.version !== found.id || released.deployment !== deployment.id)
    throw new Error("Unexpected release");
  for (const text of texts)
    if (found.bindings.find((binding) => binding.name === text).text !== released.texts[text])
      throw new Error("Unexpected value of " + text);
}

/**
 * The settings that GitHub has. A wrong one stops the release, and no error quotes
 * it. So does a missing list of Workers, because the Worker would keep the earlier
 * one and with it a Worker that the owner took off.
 */
export function collect(env) {
  if (!env.LOGIN_WORKERS) throw new Error('Missing LOGIN_WORKERS, which can be "none"');
  const found = settings.filter((name) => env[name]);
  const spaced = found.filter((name) => env[name] !== env[name].trim());
  if (spaced.length > 0) throw new Error("A setting has space around it: " + spaced.join(", "));
  try {
    loginWorkers(env.LOGIN_WORKERS);
  } catch {
    throw new Error("Invalid LOGIN_WORKERS");
  }
  return Object.fromEntries(found.map((name) => [name, env[name]]));
}

/**
 * Publishes the first version together with its settings and a new key for the
 * stored data, which nobody sees. A Worker that was ever deployed is left alone,
 * because another key would make its data unreadable. A version without any
 * deployment is unexpected and needs a look.
 */
export async function firstRelease(env, request = fetch, deploy = run) {
  const call = api(env, request);
  const current = read(list, await deployments(call), "Unavailable deployments");
  if (current.deployments.length > 0) return false;
  const versions = await call("scripts", "/versions?per_page=1");
  read(unused, versions, "The Worker has a version but no deployment");
  const values = collect(env);
  const missing = settings.filter((name) => !values[name]);
  if (missing.length > 0)
    throw new Error("Set these production environment secrets first: " + missing.join(", "));
  const folder = mkdtempSync(join(tmpdir(), "recludat-"));
  try {
    const file = join(folder, "settings.json");
    const all = { PROTECTION_KEY: randomBytes(32).toString("base64url"), ...values };
    writeFileSync(file, JSON.stringify(all), { mode: 0o600, flag: "wx" });
    deploy(file);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
  return true;
}

function run(file) {
  const options = ["--prebuilt", "--mode", "production", "--worker", "recludat", "--no-provision"];
  const result = spawnSync("cf", ["deploy", ...options, "--secrets-file", file], {
    cwd: directory,
    stdio: ["ignore", "inherit", "inherit"],
  });
  if (result.error || result.status !== 0) throw new Error("The first release failed");
}

/** The log settings of the build. */
export function builtLogs() {
  const path = directory + "/.cloudflare/output/v1/workers/default/worker.config.json";
  return JSON.parse(readFileSync(path, "utf8")).observability;
}

// Strict, to stop at a setting that would otherwise be left out without a sign.
const logs = v.strictObject({
  enabled: v.literal(true),
  redactQueryString: v.literal(true),
  traces: v.strictObject({ enabled: v.literal(false) }),
});
// The API can leave out what is off, and it adds settings of its own. A
// destination would send the logs out of the owner's account.
const appliedLogs = v.object({
  observability: v.object({
    enabled: v.literal(true),
    head_sampling_rate: v.literal(1),
    redact_query_string: v.literal(true),
    logs: v.object({
      enabled: v.literal(true),
      head_sampling_rate: v.literal(1),
      invocation_logs: v.literal(true),
      persist: v.literal(true),
      destinations: v.optional(v.pipe(v.array(v.unknown()), v.empty())),
    }),
    traces: v.optional(v.object({ enabled: v.optional(v.literal(false)) })),
  }),
});

/**
 * The logs belong to the Worker and not to a version, and `cf` does not send them
 * with a new version.
 */
export async function applyLogs(env, built = builtLogs(), request = fetch) {
  const call = api(env, request);
  read(logs, built, "Unexpected log settings");
  // Every value is explicit, so that a change made elsewhere does not survive.
  const observability = {
    enabled: true,
    head_sampling_rate: 1,
    redact_query_string: true,
    logs: { enabled: true, head_sampling_rate: 1, invocation_logs: true, persist: true },
    traces: { enabled: false },
  };
  await call("scripts", "/script-settings", { observability });
  read(appliedLogs, await call("scripts", "/script-settings"), "Unapplied log settings");
}
