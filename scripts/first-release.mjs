// Installs the MCP Worker's settings with its first version. A Worker that already has one is
// left alone: later versions inherit the settings.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { settings } from "./deployment.mjs";

export async function firstRelease(env, request = fetch, deploy = run) {
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = env;
  if (!/^[0-9a-f]{32}$/u.test(account ?? "") || !token)
    throw new Error("Missing or invalid deployment configuration");
  async function read(path) {
    // Do not leak API bodies or headers into job logs.
    try {
      const response = await request(
        "https://api.cloudflare.com/client/v4/accounts/" +
          account +
          "/workers/scripts/recludat-mcp" +
          path,
        {
          method: "GET",
          headers: { Authorization: "Bearer " + token },
          redirect: "error",
          signal: AbortSignal.timeout(15_000),
        },
      );
      const body = response.status === 200 ? await response.json() : undefined;
      if (body?.success === true) return body.result;
    } catch {
      // All transport and parsing failures stop the release.
    }
    throw new Error("Unavailable deployment metadata for mcp");
  }
  const versions = (await read("/versions?per_page=1"))?.items;
  const deployments = (await read("/deployments?per_page=1"))?.deployments;
  if (!Array.isArray(versions) || !Array.isArray(deployments))
    throw new Error("Unexpected deployment metadata for mcp");
  // The check that follows this step verifies an existing version.
  if (versions.length > 0) return false;
  if (deployments.length > 0) throw new Error("Unexpected deployment for mcp");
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
      ? "Published the first MCP version with its settings."
      : "The MCP Worker already has a version. Nothing to install.",
  );
