// No dependencies, custom API endpoints or raw API diagnostics in the token-bearing step.
const contract = {
  vault: ["PROTECTION_KEY"],
  sync: ["PROTECTION_KEY"],
  mcp: ["MCP_HOST", "ACCESS_ISSUER", "ACCESS_AUDIENCE", "ENROLL_AUDIENCE", "OWNER_SUBJECT"],
};
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;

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

export async function checkDeployment(account, token, request = fetch) {
  if (
    typeof account !== "string" ||
    !/^[0-9a-f]{32}$/u.test(account) ||
    typeof token !== "string" ||
    !token
  ) {
    throw new Error("Missing or invalid deployment configuration");
  }
  for (const [worker, expected] of Object.entries(contract)) {
    const url =
      "https://api.cloudflare.com/client/v4/accounts/" +
      account +
      "/workers/scripts/recludat-" +
      worker;
    async function read(path) {
      // Do not leak API bodies, headers, parser errors or binding names into job logs.
      try {
        const response = await request(url + path, {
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
    const latest = await read("/versions?per_page=1");
    const id = Array.isArray(latest.items) ? latest.items[0]?.id : undefined;
    if (typeof id !== "string" || !uuid.test(id)) {
      throw new Error("No valid latest version for " + worker);
    }
    const detail = await read("/versions/" + id);
    if (detail.id !== id || !ready(detail.resources?.bindings, expected)) {
      throw new Error("Unverified required secret bindings for " + worker);
    }
    const current = await read("/deployments?per_page=1");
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
  }
}
