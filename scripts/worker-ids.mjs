// Reads the IDs that Cloudflare gave the calling Workers. The build puts them
// into the Workers that they call. The one without a suffix replaces the three
// and takes over their history. No dependencies in this step: it holds
// the token.
import { appendFileSync } from "node:fs";
import { workerId } from "./deployment.mjs";

const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token, GITHUB_OUTPUT } = process.env;
for (const worker of ["mcp", "vault", ""]) {
  const id = await workerId(account, token, worker);
  console.log("::add-mask::" + id);
  appendFileSync(GITHUB_OUTPUT, `${worker || "recludat"}=${id}\n`);
}
