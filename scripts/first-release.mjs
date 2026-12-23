// Installs the MCP Worker's settings with its first deployment. A deployed Worker is left alone:
// later versions inherit the settings. A version that was uploaded but never activated is replaced.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { empty, settings } from "./deployment.mjs";

export async function firstRelease(env, request = fetch, deploy = run) {
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = env;
  if (!/^[0-9a-f]{32}$/u.test(account ?? "") || !token)
    throw new Error("Missing or invalid deployment configuration");
  let current;
  // Do not leak API bodies or headers into job logs.
  try {
    const response = await request(
      "https://api.cloudflare.com/client/v4/accounts/" +
        account +
        "/workers/scripts/recludat-mcp/deployments?per_page=1",
      {
        method: "GET",
        headers: { Authorization: "Bearer " + token },
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      },
    );
    const body = response.status === 200 ? await response.json() : undefined;
    if (body?.success === true) current = body.result;
  } catch {
    // All transport and parsing failures stop the release.
  }
  if (!Array.isArray(current?.deployments))
    throw new Error("Unavailable deployment metadata for mcp");
  if (!empty(current)) return false;
  const missing = settings.filter((name) => !env[name]?.trim() || env[name] !== env[name].trim());
  if (missing.length > 0)
    throw new Error("Set these production environment secrets first: " + missing.join(", "));
  const directory = mkdtempSync(join(tmpdir(), "recludat-mcp-"));
  try {
    const file = join(directory, "settings.json");
    const values = Object.fromEntries(settings.map((name) => [name, env[name]]));
    writeFileSync(file, JSON.stringify(values), { mode: 0o600, flag: "wx" });
    deploy(file);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  return true;
}

function run(file) {
  const result = spawnSync(
    "cf",
    [
      "deploy",
      "--prebuilt",
      "--mode",
      "production",
      "--worker",
      "recludat-mcp",
      "--no-provision",
      "--secrets-file",
      file,
    ],
    {
      cwd: fileURLToPath(new URL("../workers/mcp", import.meta.url)),
      stdio: ["ignore", "inherit", "inherit"],
    },
  );
  if (result.error || result.status !== 0) throw new Error("The first MCP release failed");
}

if (process.argv[1] === fileURLToPath(import.meta.url))
  console.log(
    (await firstRelease(process.env))
      ? "Published the MCP Worker with its settings."
      : "The MCP Worker is already deployed. Nothing to install.",
  );
