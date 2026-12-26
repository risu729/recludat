import { readFileSync } from "node:fs";
import { applyLogs } from "./deployment.mjs";

const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
for (const worker of ["vault", "sync", "mcp"]) {
  const path = `workers/${worker}/.cloudflare/output/v1/workers/default/worker.config.json`;
  const { observability } = JSON.parse(readFileSync(path, "utf8"));
  await applyLogs(account, token, worker, observability);
  console.log("Applied the log settings of recludat-" + worker + ".");
}
