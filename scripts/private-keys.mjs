import { randomBytes } from "node:crypto";
import { setTimeout as pause } from "node:timers/promises";
import { privateShape } from "./deployment.mjs";

const vault = "vault";
const sync = "sync";
const opaque = /^[0-9a-f]{32}$/u;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const binding = { name: "PROTECTION_KEY", type: "secret_text" };

function requireState(ok) {
  if (!ok) throw new Error("Unverified private Worker state");
}

function secret(item) {
  return item?.name === binding.name && item.type === binding.type;
}

// Use the existing ID-scoped Editor grant. Never accept a URL, Worker name,
// binding name or key material from an event or command line.
export async function initialize(
  env,
  request = fetch,
  delay = pause,
  random = randomBytes,
  report = console.log,
) {
  const account = env.CLOUDFLARE_ACCOUNT_ID;
  const token = env.CLOUDFLARE_API_TOKEN;
  requireState(
    env.GITHUB_REPOSITORY === "risu729/recludat" &&
      env.GITHUB_REF === "refs/heads/main" &&
      env.GITHUB_REF_PROTECTED === "true" &&
      env.GITHUB_EVENT_NAME === "push" &&
      env.GITHUB_RUN_ATTEMPT === "1" &&
      !env.RUNNER_DEBUG &&
      /^[0-9a-f]{40}$/u.test(env.GITHUB_SHA) &&
      env.GH_TOKEN &&
      opaque.test(account) &&
      token,
  );
  const root = "https://api.cloudflare.com/client/v4/accounts/" + account + "/workers";
  async function json(url, options) {
    const response = await request(url, {
      ...options,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    requireState(response.status === 200);
    return response.json();
  }
  async function currentHead() {
    const head = await json("https://api.github.com/repos/risu729/recludat/git/ref/heads/main", {
      method: "GET",
      headers: { Authorization: "Bearer " + env.GH_TOKEN },
    });
    requireState(head?.object?.sha === env.GITHUB_SHA);
  }
  function accepted(response) {
    requireState(
      response?.success === true &&
        (response.errors == null || (Array.isArray(response.errors) && !response.errors.length)),
    );
  }
  async function call(path) {
    const response = await json(root + path, {
      method: "GET",
      headers: { Authorization: "Bearer " + token },
    });
    accepted(response);
    return response.result;
  }
  async function inspect(target, installed) {
    const name = "recludat-" + target;
    const worker = await call("/workers/" + name);
    requireState(
      worker?.name === name &&
        typeof worker.id === "string" &&
        opaque.test(worker.id) &&
        worker.logpush === false &&
        Array.isArray(worker.tail_consumers) &&
        worker.tail_consumers.length === 0 &&
        worker.subdomain?.enabled === false &&
        worker.subdomain?.previews_enabled === false,
    );
    const version = await call("/workers/" + worker.id + "/versions/latest");
    requireState(
      typeof version?.id === "string" &&
        uuid.test(version.id) &&
        Number.isSafeInteger(version.number) &&
        version.number > 0 &&
        privateShape(target, version, installed),
    );
    const path = "/scripts/" + name;
    const secrets = await call(path + "/secrets");
    requireState(
      Array.isArray(secrets) && secrets.length === Number(installed) && secrets.every(secret),
    );
    const active = (await call(path + "/deployments?per_page=1"))?.deployments?.[0];
    requireState(
      typeof active?.id === "string" &&
        uuid.test(active.id) &&
        active.strategy === "percentage" &&
        Array.isArray(active.versions) &&
        active.versions.length === 1 &&
        active.versions[0]?.percentage === 100 &&
        active.versions[0].version_id === version.id,
    );
    return { id: worker.id, version: version.id, number: version.number, deployment: active.id };
  }
  async function unchanged(target, before, installed) {
    const current = await inspect(target, installed);
    requireState(
      current.id === before.id &&
        current.version === before.version &&
        current.number === before.number &&
        current.deployment === before.deployment,
    );
  }
  async function confirmSync(before) {
    for (let i = 0; i < 6; i++) {
      let after;
      try {
        after = await inspect(sync, true);
      } catch {
        await delay(2000);
        continue;
      }
      requireState(
        after.id === before.id &&
          after.number > before.number &&
          after.version !== before.version &&
          after.deployment !== before.deployment,
      );
      return after;
    }
    throw new Error("Unconfirmed Worker update");
  }

  // Only these baseline versions were reviewed for this recovery. The
  // deployment grant is restricted to their immutable Worker IDs.
  await currentHead();
  const initialVault = await inspect(vault, true);
  const initialSync = await inspect(sync, false);
  requireState(
    initialVault.id !== initialSync.id && initialVault.number === 15 && initialSync.number === 14,
  );
  report("Verified the partial setup.");
  await unchanged(vault, initialVault, true);
  await currentHead();
  await unchanged(sync, initialSync, false);
  const text = random(32).toString("base64url");
  requireState(text.length === 43);
  report("Verified empty Sync immediately before the single write.");
  // Never repeat a PUT. Read both sides even when its acknowledgement is
  // missing. An ambiguous response cannot authorize another operation.
  let acknowledged = false;
  try {
    const response = await json(root + "/scripts/recludat-sync/secrets", {
      method: "PUT",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ ...binding, text }),
    });
    accepted(response);
    requireState(
      (response.result?.name === undefined || response.result.name === binding.name) &&
        (response.result?.type === undefined || response.result.type === binding.type),
    );
    acknowledged = true;
  } catch {
    report("Write unconfirmed. Checking read-only metadata.");
  }
  let updatedSync;
  try {
    updatedSync = await confirmSync(initialSync);
    report("Verified a new active Sync version.");
  } finally {
    await unchanged(vault, initialVault, true);
  }
  await unchanged(sync, updatedSync, true);
  report("Verified unchanged Vault and active Sync.");
  requireState(acknowledged);
}
