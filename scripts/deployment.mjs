// No dependencies, custom API endpoints or raw API diagnostics in the token-bearing step.
export const settings = [
  "MCP_HOST",
  "ACCESS_ISSUER",
  "ACCESS_AUDIENCE",
  "ENROLL_AUDIENCE",
  "OWNER_SUBJECT",
];
const contract = {
  vault: ["PROTECTION_KEY"],
  sync: ["PROTECTION_KEY"],
  mcp: settings,
};
// Which Workers a Worker recognizes, and the audiences of the tokens it can get.
const recognized = {
  vault: ["MCP_WORKER_ID", "LUSTRET_WORKER_ID", "RECLUDAT_WORKER_ID", "KOGANE_WORKER_IDS"],
  sync: ["MCP_WORKER_ID", "VAULT_WORKER_ID"],
  mcp: [],
};
const audiences = {
  vault: { SOURCE_TOKEN: "recludat-sync/source-v1" },
  sync: {},
  mcp: {
    READ_TOKEN: "recludat-vault/read-v1",
    WRITE_TOKEN: "recludat-vault/write-v1",
    ENROLL_VAULT_TOKEN: "recludat-vault/enroll-v1",
    ENROLL_SYNC_TOKEN: "recludat-sync/enroll-v1",
  },
};
const hostname = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]+$/u;
const hex = /^[0-9a-f]{32}$/u;
// This one can name several Workers.
const list = "KOGANE_WORKER_IDS";
const newest = "RECLUDAT_WORKER_ID";
const hexes = /^[0-9a-f]{32}(?:,[0-9a-f]{32})*$/u;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;

// The number of bindings that identify callers, or undefined if one is wrong.
// The version that a release replaces can predate them all, or only the ID of
// the Worker that replaces the three. The released version must have them, with the values that
// the build received.
function callerBindings(worker, bindings, ids) {
  const has = (name) => bindings.some((b) => b.name === name);
  const texts = (recognized[worker].length ? ["ACCOUNT_ID", ...recognized[worker]] : []).filter(
    (name) => ids || name !== newest || has(name),
  );
  const tokens = Object.entries(audiences[worker]);
  const names = [...texts, ...tokens.map(([name]) => name)];
  if (!ids && !names.some(has)) return 0;
  const valid =
    texts.every((name) =>
      bindings.some(
        (b) =>
          b.name === name &&
          b.type === "plain_text" &&
          (ids ? b.text === ids[name] : (name === list ? hexes : hex).test(b.text)),
      ),
    ) &&
    tokens.every(([name, audience]) =>
      // As with service properties, the API may omit these fields.
      bindings.some(
        (b) =>
          b.name === name &&
          b.type === "oidc_token" &&
          (b.audience === undefined || b.audience === audience) &&
          (b.alg === undefined || b.alg === "ES256"),
      ),
    );
  return valid ? names.length : undefined;
}

export function privateShape(worker, version, installed, ids) {
  const vault = worker === "vault";
  if (!vault && worker !== "sync") return false;
  const state = version?.exports?.[vault ? "VaultState" : "SyncState"];
  // The version that a release replaces can still have what only the comparison
  // harness used. The released version cannot.
  const bindings = version?.bindings?.filter?.((b) => ids || vault || b?.name !== "INGEST");
  return (
    state?.type === "durable-object" &&
    state.storage === "sqlite" &&
    (state.state === undefined || state.state === "created") &&
    !(ids && ["SyncIngress", "Pateat"].some((name) => Object.hasOwn(version.exports, name))) &&
    ready(bindings, installed ? contract[worker] : []) &&
    bindings.length === Number(installed) + Number(vault) + callerBindings(worker, bindings, ids) &&
    (!vault ||
      bindings.some(
        (b) =>
          b.type === "service" &&
          b.name === "PROVIDER" &&
          b.service === "recludat-sync" &&
          b.entrypoint === "Refresh" &&
          b.environment === "production" &&
          (b.props === undefined ||
            (b.props?.consumer === "recludat-vault" &&
              b.props.scope === "source-v1" &&
              Object.keys(b.props).length === 2)),
      ))
  );
}

function managementShape(version, ids) {
  const bindings = version?.bindings;
  if (
    !ready(bindings, contract.mcp) ||
    bindings.length !== contract.mcp.length + 5 + callerBindings("mcp", bindings, ids)
  )
    return false;
  const service = (name, worker, entrypoint, consumer, scope) =>
    bindings.some(
      (b) =>
        b.name === name &&
        b.type === "service" &&
        b.service === worker &&
        b.entrypoint === entrypoint &&
        b.environment === "production" &&
        (b.props === undefined ||
          (b.props?.consumer === consumer &&
            b.props.scope === scope &&
            Object.keys(b.props).length === 2)),
    );
  return (
    bindings.some((b) => b.name === "ASSETS" && b.type === "assets") &&
    service("OWNER_SYNC", "recludat-sync", "Enrollment", "recludat-owner", "enroll-v1") &&
    service("OWNER_VAULT", "recludat-vault", "Enrollment", "recludat-owner", "enroll-v1") &&
    service("MANAGEMENT", "recludat-vault", "Management", "recludat-mcp", "read-v1") &&
    service("CHANGES", "recludat-vault", "Changes", "recludat-mcp", "write-v1")
  );
}

function ready(bindings, expected) {
  if (
    !Array.isArray(bindings) ||
    bindings.some(
      (binding) => typeof binding?.name !== "string" || typeof binding.type !== "string",
    ) ||
    new Set(bindings.map((binding) => binding.name)).size !== bindings.length
  )
    return false;
  const names = bindings
    .filter((binding) => binding.type === "secret_text")
    .map((binding) => binding.name);
  return names.length === expected.length && expected.every((name) => names.includes(name));
}

async function metadata(account, token, worker, path, resource, request, body, update = "PUT") {
  const root = "https://api.cloudflare.com/client/v4/accounts/" + account + "/workers/";
  // Do not leak API bodies, headers, parser errors or binding names into job logs.
  try {
    const response = await request(
      root + resource + "/" + (worker ? "recludat-" + worker : "recludat") + path,
      {
        method: body ? update : "GET",
        headers: {
          Authorization: "Bearer " + token,
          ...(body && { "Content-Type": "application/json" }),
        },
        ...(body && { body: JSON.stringify(body) }),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      },
    );
    if (response.status === 200) {
      const answer = await response.json();
      // The versions list can omit errors on success.
      if (
        answer?.success === true &&
        answer.result &&
        (answer.errors == null || (Array.isArray(answer.errors) && answer.errors.length === 0))
      )
        return answer.result;
    }
  } catch {
    // All transport and parsing failures stop deployment.
  }
  throw new Error("Unavailable deployment metadata for " + (worker || "recludat"));
}

// The ID that Cloudflare assigned to a Worker. It names the Worker in its tokens.
// The Worker that replaces the three has no suffix in its name.
export async function workerId(account, token, worker, request = fetch) {
  if (!hex.test(account ?? "") || !token || !(worker === "" || Object.hasOwn(contract, worker)))
    throw new Error("Missing or invalid deployment configuration");
  const { id } = await metadata(account, token, worker, "", "workers", request);
  if (typeof id !== "string" || !hex.test(id))
    throw new Error("Unavailable ID for " + (worker || "recludat"));
  return id;
}

// No build declares a schedule, and `cf` leaves an earlier one in place.
export async function removeSchedules(account, token, request = fetch) {
  if (!hex.test(account ?? "") || !token)
    throw new Error("Missing or invalid deployment configuration");
  const schedules = async (body) => {
    const result = await metadata(account, token, "mcp", "/schedules", "scripts", request, body);
    if (!Array.isArray(result.schedules)) throw new Error("Unavailable schedules for mcp");
    return result.schedules.length;
  };
  if ((await schedules()) === 0) return false;
  if ((await schedules([])) !== 0) throw new Error("Unremoved schedules for mcp");
  return true;
}

// The logs belong to the Worker and not to a version, and `cf` does not send them
// with a new version. `config` is the `observability` of the build.
export async function applyLogs(account, token, worker, config, request = fetch) {
  if (!hex.test(account ?? "") || !token || !Object.hasOwn(contract, worker))
    throw new Error("Missing or invalid deployment configuration");
  const { enabled, redactQueryString = false, traces, ...unknown } = config ?? {};
  // Stop at a setting that would otherwise be left out without a sign.
  if (enabled !== true || traces?.enabled !== false || Object.keys(unknown).length > 0)
    throw new Error("Unexpected log settings for " + worker);
  const call = (body) =>
    metadata(account, token, worker, "/script-settings", "scripts", request, body, "PATCH");
  // Every value is explicit, so that a change made elsewhere does not survive.
  const wanted = {
    enabled,
    head_sampling_rate: 1,
    redact_query_string: redactQueryString,
    logs: { enabled: true, head_sampling_rate: 1, invocation_logs: true, persist: true },
    traces: { enabled: false },
  };
  await call({ observability: wanted });
  const { observability: found } = await call();
  // A destination would send the logs out of the owner's account.
  if (!holds(found, wanted) || found.logs.destinations?.length > 0)
    throw new Error("Unapplied log settings for " + worker);
}
// The API can leave out what is off, and it adds settings of its own.
function holds(found, wanted) {
  return Object.entries(wanted).every(([key, value]) =>
    typeof value === "object" ? holds(found?.[key], value) : (found?.[key] ?? false) === value,
  );
}

export function empty(current) {
  return Array.isArray(current?.deployments) && current.deployments.length === 0;
}

// The infrastructure repository manages the host. It is the only custom domain
// that a Worker may have, and only the MCP Worker.
export async function checkDeployment(
  account,
  token,
  host,
  request = fetch,
  released,
  through = "mcp",
) {
  if (
    typeof account !== "string" ||
    !hex.test(account) ||
    typeof token !== "string" ||
    !token ||
    typeof host !== "string" ||
    !hostname.test(host) ||
    !Object.hasOwn(contract, through)
  ) {
    throw new Error("Missing or invalid deployment configuration");
  }
  const ids = released && { ACCOUNT_ID: account, ...released.ids };
  const single = [...recognized.sync, ...recognized.vault.filter((name) => name !== list)];
  if (ids && !(single.every((name) => hex.test(ids[name])) && hexes.test(ids[list])))
    throw new Error("Missing or invalid Worker IDs");
  for (const [worker, expected] of Object.entries(contract)) {
    const read = (path, resource = "scripts") =>
      metadata(account, token, worker, path, resource, request);

    const domain = await read("/subdomain");
    if (domain.enabled !== false || domain.previews_enabled !== false) {
      throw new Error("Unverified development or preview URL settings for " + worker);
    }
    const { references } = await read("", "workers");
    if (!Array.isArray(references?.domains))
      throw new Error("Unavailable custom domains for " + worker);
    const hosts = references.domains.map((attached) => attached?.hostname);
    if (hosts.length > 1 || hosts.some((name) => worker !== "mcp" || name !== host))
      throw new Error("Unexpected custom domains for " + worker);
    const current = await read("/deployments?per_page=1");
    // Until its first release the MCP Worker answers nothing and has no settings to check.
    if (worker === "mcp" && released === undefined && empty(current)) return;
    const latest = await read("/versions?per_page=1");
    const id = Array.isArray(latest.items) ? latest.items[0]?.id : undefined;
    if (typeof id !== "string" || !uuid.test(id)) {
      throw new Error("No valid latest version for " + worker);
    }
    const detail = await read("/versions/" + id);
    if (detail.id !== id || !ready(detail.resources?.bindings, expected)) {
      throw new Error("Unverified required secret bindings for " + worker);
    }
    const version = await read("/versions/latest", "workers");
    const matches =
      worker === "mcp" ? managementShape(version, ids) : privateShape(worker, version, true, ids);
    if (version.id !== id || !matches) {
      throw new Error("Unverified Worker configuration for " + worker);
    }
    const deployment = Array.isArray(current.deployments) ? current.deployments[0] : undefined;
    const versions = deployment?.versions;
    if (
      typeof deployment?.id !== "string" ||
      !uuid.test(deployment.id) ||
      deployment.strategy !== "percentage" ||
      !Array.isArray(versions) ||
      versions.length !== 1 ||
      versions[0]?.version_id !== id ||
      versions[0]?.percentage !== 100
    ) {
      throw new Error("Latest version is not fully deployed for " + worker);
    }
    if (
      released !== undefined &&
      (released[worker]?.version !== id || released[worker]?.deployment !== deployment.id)
    ) {
      throw new Error("Unexpected release for " + worker);
    }
    if (worker === through) return;
  }
}
