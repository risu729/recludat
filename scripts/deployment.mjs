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
const hostname = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]+$/u;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;

export function privateShape(worker, version, installed) {
  const vault = worker === "vault";
  if (!vault && worker !== "sync") return false;
  const state = version?.exports?.[vault ? "VaultState" : "SyncState"];
  let bindings = version?.bindings;
  // A release of Sync can pin one Vaultwarden server.
  const pin = Array.isArray(bindings)
    ? bindings.findIndex((b) => b?.type === "plain_text" && b.name === "VAULTWARDEN_ORIGIN")
    : -1;
  if (!vault && pin >= 0) bindings = bindings.toSpliced(pin, 1);
  return (
    state?.type === "durable-object" &&
    state.storage === "sqlite" &&
    (state.state === undefined || state.state === "created") &&
    ready(bindings, installed ? contract[worker] : []) &&
    bindings.length === (installed ? 2 : 1) &&
    bindings.some(
      (b) =>
        b.type === "service" &&
        b.name === (vault ? "PROVIDER" : "INGEST") &&
        b.service === (vault ? "recludat-sync" : "recludat-vault") &&
        b.entrypoint === (vault ? "Refresh" : "SyncIngress") &&
        b.environment === "production" &&
        (b.props === undefined ||
          (vault &&
            b.props?.consumer === "recludat-vault" &&
            b.props.scope === "source-v1" &&
            Object.keys(b.props).length === 2)),
    )
  );
}

// The version that a release replaces can predate the write binding. The
// released version must have it.
function managementShape(version, released) {
  const bindings = version?.bindings;
  const writes = released || bindings?.some?.((b) => b?.name === "CHANGES");
  if (!ready(bindings, contract.mcp) || bindings.length !== contract.mcp.length + (writes ? 5 : 4))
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
    (!writes || service("CHANGES", "recludat-vault", "Changes", "recludat-mcp", "write-v1"))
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

export function empty(current) {
  return Array.isArray(current?.deployments) && current.deployments.length === 0;
}

// host is the only custom domain that a Worker may have, and only the MCP Worker.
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
    !/^[0-9a-f]{32}$/u.test(account) ||
    typeof token !== "string" ||
    !token ||
    typeof host !== "string" ||
    !hostname.test(host) ||
    !Object.hasOwn(contract, through)
  ) {
    throw new Error("Missing or invalid deployment configuration");
  }
  for (const [worker, expected] of Object.entries(contract)) {
    const root = "https://api.cloudflare.com/client/v4/accounts/" + account + "/workers/";
    async function read(path, resource = "scripts") {
      // Do not leak API bodies, headers, parser errors or binding names into job logs.
      try {
        const response = await request(root + resource + "/recludat-" + worker + path, {
          method: "GET",
          headers: { Authorization: "Bearer " + token },
          redirect: "error",
          signal: AbortSignal.timeout(15_000),
        });
        if (response.status === 200) {
          const body = await response.json();
          // The versions list can omit errors on success.
          if (
            body?.success === true &&
            body.result &&
            (body.errors == null || (Array.isArray(body.errors) && body.errors.length === 0))
          )
            return body.result;
        }
      } catch {
        // All transport and parsing failures stop deployment.
      }
      throw new Error("Unavailable deployment metadata for " + worker);
    }

    const domain = await read("/subdomain");
    if (domain.enabled !== false || domain.previews_enabled !== false) {
      throw new Error("Unverified development or preview URL settings for " + worker);
    }
    const { references } = await read("", "workers");
    if (!Array.isArray(references?.domains))
      throw new Error("Unavailable custom domains for " + worker);
    const hosts = references.domains.map((attached) => attached?.hostname);
    // The first release that names the host attaches it.
    const attached = worker === "mcp" && (released !== undefined || hosts.length > 0);
    if (hosts.length !== (attached ? 1 : 0) || (attached && hosts[0] !== host))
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
      worker === "mcp"
        ? managementShape(version, released !== undefined)
        : privateShape(worker, version, true);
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
